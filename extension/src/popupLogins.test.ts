import { beforeEach, describe, expect, it, vi } from 'vitest';

const client = vi.hoisted(() => ({
  request: vi.fn(),
  changeLogin: vi.fn(),
  codeFor: vi.fn(),
  addOtp: vi.fn(),
}));
vi.mock('./shared/client', () => client);
const ext = vi.hoisted(() => ({
  runtime: { sendMessage: vi.fn(async () => null) },
  tabs: { query: vi.fn() },
}));
vi.mock('./shared/ext', () => ({ ext }));

import { siteLogins, tabOrigin } from './popupLogins';

const LOGINS = [
  { id: 'e1', title: 'Bank', username: 'alice', exact: true, otp: false },
  { id: 'e2', title: 'Bank (old)', username: '', exact: false, otp: false },
];

async function settle(): Promise<void> {
  for (let i = 0; i < 5; i += 1) await new Promise((resolve) => setTimeout(resolve, 0));
}

async function shown(): Promise<HTMLElement> {
  const section = siteLogins('https://bank.example');
  document.body.replaceChildren(section);
  await settle();
  return section;
}

function inputs(root: ParentNode): [HTMLInputElement, HTMLInputElement] {
  const [first, second] = root.querySelectorAll('input');
  if (!first || !second) throw new Error('no form');
  return [first, second];
}

function buttonNamed(root: ParentNode, name: string): HTMLButtonElement {
  const found = [...root.querySelectorAll('button')].find(
    (b) => b.textContent === name || b.getAttribute('aria-label') === name,
  );
  if (!found) throw new Error(`no button ${name}`);
  return found;
}

beforeEach(() => {
  client.request.mockReset();
  client.request.mockResolvedValue({ ok: true, value: { logins: LOGINS } });
  client.changeLogin.mockReset();
  client.changeLogin.mockResolvedValue({ ok: true, value: undefined });
  ext.runtime.sendMessage.mockClear();
});

describe('the tab', () => {
  it('names the site by the tab the browser reports, for web pages only', async () => {
    ext.tabs.query.mockResolvedValue([{ id: 1, url: 'https://www.bank.example/login?next=/' }]);
    expect(await tabOrigin()).toBe('https://www.bank.example');
    ext.tabs.query.mockResolvedValue([{ id: 1, url: 'chrome://settings' }]);
    expect(await tabOrigin()).toBeNull();
    ext.tabs.query.mockResolvedValue([{ id: 1 }]);
    expect(await tabOrigin()).toBeNull();
  });
});

describe("the site's logins", () => {
  it('are listed with a way to edit each', async () => {
    const section = await shown();
    expect(client.request).toHaveBeenCalledWith({ logins: { origin: 'https://bank.example' } });
    expect(section.querySelector('h2')?.textContent).toBe('Logins for bank.example');
    expect(section.querySelectorAll('li.login')).toHaveLength(2);
    buttonNamed(section, 'Edit “Bank” (alice)');
  });

  it('show the username first, the title under it, or the title over “No username”', async () => {
    const section = await shown();
    const lines = [...section.querySelectorAll('li.login')].map((row) =>
      [...row.querySelectorAll('.login-text > span')].map((line) => line.textContent),
    );
    expect(lines).toEqual([
      ['alice', 'Bank'],
      ['Bank (old)', 'No username'],
    ]);
  });

  it('say to update an app that doesn’t know of their 2FA', async () => {
    const hint = 'Update SSH Key Manager to fill 2FA codes.';
    expect((await shown()).textContent).not.toContain(hint);
    const old = LOGINS.map(({ otp: _, ...login }) => login);
    client.request.mockResolvedValue({ ok: true, value: { logins: old } });
    const section = await shown();
    expect(section.textContent).toContain(hint);
    expect(section.querySelectorAll('li.login')).toHaveLength(2);
  });

  it('have their 2FA code under them, asked for one after another without a question', async () => {
    const logins = [
      ...LOGINS.map((login) => ({ ...login, otp: true })),
      { id: 'e3', title: 'Plain', username: 'carol', exact: true, otp: false },
    ];
    client.request.mockResolvedValue({ ok: true, value: { logins } });
    client.codeFor.mockImplementation(async (_origin: string, id: string) =>
      id === 'e1'
        ? { ok: true, value: { code: '123456', validFor: 20, period: 30 } }
        : { ok: false, problem: 'notAllowed' },
    );
    const section = await shown();
    const rows = [...section.querySelectorAll('li.login')];
    expect(rows.map((row) => row.querySelector('.login-code')?.textContent ?? null)).toEqual([
      '2FA code for “Bank” (alice)123 45620Copy',
      'Show 2FA code',
      null,
    ]);
    expect(client.codeFor.mock.calls).toEqual([
      ['https://bank.example', 'e1', false],
      ['https://bank.example', 'e2', false],
    ]);
    // Back from the form, the code is there again.
    buttonNamed(section, 'Edit “Bank” (alice)').click();
    expect(section.querySelector('.digits')).toBeNull();
    buttonNamed(section, 'Cancel').click();
    await settle();
    expect(section.querySelector('.digits')?.textContent).toBe('123 456');
  });

  it('send only what the user changed', async () => {
    const section = await shown();
    buttonNamed(section, 'Edit “Bank” (alice)').click();
    const [username, password] = inputs(section);
    expect(username.value).toBe('alice');
    expect(password.value).toBe('');
    password.value = 'n3w';
    section.querySelector('form')?.requestSubmit();
    await settle();
    expect(client.changeLogin).toHaveBeenCalledWith('https://bank.example', {
      edit: { entryId: 'e1', password: 'n3w' },
    });
    expect(ext.runtime.sendMessage).toHaveBeenCalledWith({
      kind: 'loginsChanged',
      origin: 'https://bank.example',
    });
    expect(section.querySelector('[role=status]')?.textContent).toContain('Saved');

    buttonNamed(section, 'Edit “Bank” (alice)').click();
    const [renamed] = inputs(section);
    renamed.value = ' alice2 ';
    section.querySelector('form')?.requestSubmit();
    await settle();
    expect(client.changeLogin).toHaveBeenLastCalledWith('https://bank.example', {
      edit: { entryId: 'e1', username: 'alice2' },
    });
  });

  it('say when the app is too old to change them', async () => {
    client.changeLogin.mockResolvedValue({ ok: false, problem: 'outdatedApp' });
    const section = await shown();
    buttonNamed(section, 'Edit “Bank” (alice)').click();
    const [, password] = inputs(section);
    password.value = 'n3w';
    section.querySelector('form')?.requestSubmit();
    await settle();
    expect(section.querySelector('[role=alert]')?.textContent).toBe(
      'Update SSH Key Manager to change logins here.',
    );
    // The typed password doesn't stay in the field.
    expect(password.value).toBe('');
  });

  it.each([
    ['edited', 'Edit “Bank” (alice)', 'Save'],
    ['removed', 'Edit “Bank (old)”', 'Move to recycle bin'],
  ])(
    'show the list as it is now when the login was changed in the app (%s)',
    async (_, edit, act) => {
      client.changeLogin.mockResolvedValue({ ok: false, problem: 'notFound' });
      const section = await shown();
      buttonNamed(section, edit).click();
      if (act === 'Save') {
        inputs(section)[1].value = 'n3w';
        section.querySelector('form')?.requestSubmit();
      } else {
        buttonNamed(section, act).click();
        buttonNamed(section, act).click();
      }
      client.request.mockResolvedValue({ ok: true, value: { logins: [LOGINS[0]] } });
      await settle();
      // No stale form: the list again, fetched afresh, and a line saying why.
      expect(section.querySelector('form')).toBeNull();
      expect(section.querySelectorAll('li.login')).toHaveLength(1);
      const status = section.querySelector('.logins-status');
      expect(status?.textContent).toBe('This login was removed or changed in the app.');
      expect(status?.classList.contains('problem')).toBe(true);
      expect(document.activeElement?.tagName).toBe('H2');
    },
  );

  it('go to the recycle bin only once the user confirms', async () => {
    const section = await shown();
    buttonNamed(section, 'Edit “Bank (old)”').click();
    buttonNamed(section, 'Move to recycle bin').click();
    expect(client.changeLogin).not.toHaveBeenCalled();
    expect(section.querySelector('.confirm-text')?.textContent).toContain('restore');
    // The safe choice has focus.
    expect(document.activeElement?.textContent).toBe('Keep login');
    buttonNamed(section, 'Keep login').click();
    expect(client.changeLogin).not.toHaveBeenCalled();

    buttonNamed(section, 'Edit “Bank (old)”').click();
    buttonNamed(section, 'Move to recycle bin').click();
    const confirm = [...section.querySelectorAll('button')].find((b) =>
      b.classList.contains('solid'),
    );
    confirm?.click();
    await settle();
    expect(client.changeLogin).toHaveBeenCalledWith('https://bank.example', {
      remove: { entryId: 'e2' },
    });
    expect(section.querySelector('[role=status]')?.textContent).toContain('recycle bin');
  });
});

describe('adding 2FA under the list', () => {
  it('saves it, shows its code next, and has the page offer to fill that', async () => {
    ext.tabs.query.mockResolvedValue([{ id: 7, url: 'https://bank.example/2fa' }]);
    client.addOtp.mockResolvedValue({ ok: true, value: { status: 'saved', entryId: 'e2' } });
    client.codeFor.mockResolvedValue({ ok: false, problem: 'notAllowed' });
    const section = await shown();
    buttonNamed(section, 'Add 2FA').click();
    const [key] = inputs(section);
    key.value = 'JBSWY3DPEHPK3PXP';
    const to = section.querySelector('select') as HTMLSelectElement;
    to.value = 'e2';
    client.request.mockResolvedValue({
      ok: true,
      value: { logins: LOGINS.map((login) => ({ ...login, otp: login.id === 'e2' })) },
    });
    buttonNamed(section, 'Save').click();
    await settle();
    await settle();
    expect(section.querySelector('.logins-status')?.textContent).toBe('2FA saved');
    expect(document.activeElement?.textContent).toBe('Show 2FA code');
    expect(ext.runtime.sendMessage.mock.calls).toEqual([
      [
        {
          kind: 'loginsChanged',
          origin: 'https://bank.example',
          otp: { tabId: 7, entryId: 'e2' },
        },
      ],
    ]);
    // Its form is gone, and can be opened again; Escape closes it.
    buttonNamed(section, 'Add 2FA').click();
    section
      .querySelector('form')
      ?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    expect(section.querySelector('form')).toBeNull();
    expect(document.activeElement?.textContent).toBe('Add 2FA');
  });
});
