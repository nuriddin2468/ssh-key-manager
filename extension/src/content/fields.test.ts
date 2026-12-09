import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  changeFields,
  fill,
  isSignInStep,
  loginFieldsFor,
  signInFormAgain,
  typedIn,
} from './fields';

function page(html: string): void {
  document.body.innerHTML = html;
}

function input(selector: string): HTMLInputElement {
  const element = document.querySelector<HTMLInputElement>(selector);
  if (!element) throw new Error(`no ${selector}`);
  return element;
}

afterEach(() => {
  document.body.innerHTML = '';
});

describe('login fields', () => {
  it('pairs a password with the username before it', () => {
    page(`<form>
      <input id="search" type="search">
      <input id="user" type="text" name="login">
      <input id="pass" type="password">
      <button>Sign in</button>
    </form>`);
    const fields = { username: input('#user'), password: input('#pass') };
    expect(loginFieldsFor(input('#pass'))).toEqual(fields);
    expect(loginFieldsFor(input('#user'))).toEqual(fields);
    expect(loginFieldsFor(input('#search'))).toBeNull();
  });

  it('prefers fields marked as the username', () => {
    page(`<form>
      <input id="email" type="email" autocomplete="username">
      <input id="other" type="text" name="nickname">
      <input id="pass" type="password" autocomplete="current-password">
    </form>`);
    expect(loginFieldsFor(input('#pass'))?.username).toBe(input('#email'));
    expect(loginFieldsFor(input('#other'))).toBeNull();
  });

  it('works without a form element', () => {
    page(`<div><div><input id="user" type="email"></div><input id="pass" type="password"></div>`);
    expect(loginFieldsFor(input('#user'))?.password).toBe(input('#pass'));
  });

  it('offers the username alone on the first step of a two-step login', () => {
    page(`<form><input id="id" type="email" autocomplete="username"><button>Next</button></form>`);
    expect(loginFieldsFor(input('#id'))).toEqual({ username: input('#id'), password: null });
    page(`<form><input id="q" type="text" name="query"></form>`);
    expect(loginFieldsFor(input('#q'))).toBeNull();
  });

  it('leaves new-password, hidden, disabled and one-time-code fields alone', () => {
    page(`<form>
      <input id="user" type="text">
      <input id="new" type="password" autocomplete="new-password">
      <input id="hidden" type="password" style="display:none">
      <input id="off" type="password" disabled>
      <input id="otp" type="text" autocomplete="one-time-code">
    </form>`);
    for (const id of ['#new', '#hidden', '#off', '#otp']) {
      expect(loginFieldsFor(input(id)), id).toBeNull();
    }
  });
});

describe('visibility', () => {
  // jsdom has no layout: give each element a box, as a browser would.
  function box(selector: string, left: number, top: number, width: number, height: number) {
    const element = document.querySelector<HTMLElement>(selector);
    if (!element) throw new Error(`no ${selector}`);
    const rect = { left, top, width, height, right: left + width, bottom: top + height };
    element.getBoundingClientRect = () => ({ ...rect, x: left, y: top, toJSON: () => rect });
  }

  beforeEach(() => {
    Object.defineProperty(Element.prototype, 'checkVisibility', {
      configurable: true,
      value: () => true,
    });
  });
  afterEach(() => {
    delete (Element.prototype as { checkVisibility?: unknown }).checkVisibility;
  });

  function login(passwordStyle = '', wrapperStyle = '') {
    page(`<form><div id="wrap" style="${wrapperStyle}">
      <input id="pass" type="password" style="${passwordStyle}">
    </div></form>`);
    box('#wrap', 0, 0, 300, 40);
  }

  it('offers fields big enough to see', () => {
    login();
    box('#pass', 10, 10, 200, 30);
    expect(loginFieldsFor(input('#pass'))).not.toBeNull();
    box('#pass', 10, 10, 8, 8);
    expect(loginFieldsFor(input('#pass'))).not.toBeNull();
  });

  it('leaves tiny fields alone', () => {
    login();
    box('#pass', 10, 10, 6, 6);
    expect(loginFieldsFor(input('#pass'))).toBeNull();
    box('#pass', 10, 10, 200, 4);
    expect(loginFieldsFor(input('#pass'))).toBeNull();
  });

  it('leaves nearly transparent fields alone, counting their ancestors', () => {
    login('opacity: 0.05');
    box('#pass', 10, 10, 200, 30);
    expect(loginFieldsFor(input('#pass'))).toBeNull();
    login('opacity: 0.3', 'opacity: 0.3');
    box('#pass', 10, 10, 200, 30);
    expect(loginFieldsFor(input('#pass'))).toBeNull();
    login('opacity: 0.5');
    box('#pass', 10, 10, 200, 30);
    expect(loginFieldsFor(input('#pass'))).not.toBeNull();
  });

  it('leaves fields clipped to a sliver alone', () => {
    login('', 'overflow-x: hidden; overflow-y: hidden');
    box('#wrap', 0, 0, 300, 2);
    box('#pass', 10, 10, 200, 30);
    expect(loginFieldsFor(input('#pass'))).toBeNull();
    // An absolutely placed field escapes a static box around it.
    login('position: absolute', 'overflow-x: hidden; overflow-y: hidden; position: static');
    box('#wrap', 0, 0, 300, 2);
    box('#pass', 10, 10, 200, 30);
    expect(loginFieldsFor(input('#pass'))).not.toBeNull();
  });

  it('leaves fields off the page alone', () => {
    login();
    box('#pass', -9999, 10, 200, 30);
    expect(loginFieldsFor(input('#pass'))).toBeNull();
  });
});

describe('typed logins', () => {
  const all = () => true;

  it('reads the username and password of a sent form', () => {
    page(`<form>
      <input id="user" type="text" value=" alice ">
      <input id="pass" type="password" value="hunter2">
    </form>`);
    expect(typedIn(input('#user').form as HTMLFormElement, all)).toEqual({
      username: 'alice',
      password: 'hunter2',
    });
  });

  it('takes the new password of a sign-up or password change', () => {
    page(`<form>
      <input id="user" type="email" value="bob@example.com">
      <input type="password" autocomplete="current-password" value="old">
      <input type="password" autocomplete="new-password" value="new1">
      <input type="password" autocomplete="new-password" value="new1">
    </form>`);
    expect(typedIn(input('#user').form as HTMLFormElement, all)).toEqual({
      username: 'bob@example.com',
      password: 'new1',
      change: true,
      fresh: true,
    });
  });

  it('takes the new password of an unmarked change form whose last two match', () => {
    page(`<form id="f">
      <input name="display" value="Bob B.">
      <input type="password" value="old">
      <input type="password" value="new1">
      <input type="password" value="new1">
    </form>`);
    const form = document.getElementById('f') as HTMLFormElement;
    // The display name isn't marked as a username: none is taken.
    expect(typedIn(form, all)).toEqual({
      username: '',
      password: 'new1',
      change: true,
      fresh: true,
    });
  });

  it('offers nothing when the new password and its copy differ', () => {
    page(`<form id="f">
      <input type="password" autocomplete="current-password" value="old">
      <input type="password" autocomplete="new-password" value="new1">
      <input type="password" autocomplete="new-password" value="new2">
    </form>`);
    expect(typedIn(document.getElementById('f') as HTMLFormElement, all)).toBeNull();
    page(`<form id="f">
      <input type="password" value="old">
      <input type="password" value="new1">
      <input type="password" value="new2">
    </form>`);
    expect(typedIn(document.getElementById('f') as HTMLFormElement, all)).toBeNull();
  });

  it('takes the new password when the current one was filled from the vault', () => {
    page(`<form id="f">
      <input type="hidden" autocomplete="username" value="carol">
      <input id="old" type="password" autocomplete="current-password" value="saved">
      <input id="new" type="password" autocomplete="new-password" value="fresh">
    </form>`);
    const form = document.getElementById('f') as HTMLFormElement;
    expect(typedIn(form, (field) => field.id === 'new')).toEqual({
      username: 'carol',
      password: 'fresh',
      change: true,
      fresh: true,
    });
  });

  it('marks a sign-up’s password as one to set, and not a sign-in’s', () => {
    page(`<form id="f">
      <input id="user" type="email" value="dan@example.com">
      <input type="password" autocomplete="new-password" value="mine1">
    </form>`);
    const form = () => document.getElementById('f') as HTMLFormElement;
    expect(typedIn(form(), all)).toEqual({
      username: 'dan@example.com',
      password: 'mine1',
      fresh: true,
    });
    // Unmarked, typed twice.
    page(`<form id="f">
      <input id="user" type="email" value="dan@example.com">
      <input type="password" value="mine1">
      <input type="password" value="mine1">
    </form>`);
    expect(typedIn(form(), all)).toEqual({
      username: 'dan@example.com',
      password: 'mine1',
      fresh: true,
    });
    // Two that differ are no sign-up's, nor is a sign-in's one field.
    page(`<form id="f">
      <input id="user" type="email" value="dan@example.com">
      <input type="password" value="mine1">
      <input type="password" value="mine2">
    </form>`);
    expect(typedIn(form(), all)?.fresh).toBeUndefined();
    page(`<form id="f">
      <input id="user" type="email" value="dan@example.com">
      <input type="password" autocomplete="current-password" value="mine1">
    </form>`);
    expect(typedIn(form(), all)?.fresh).toBeUndefined();
  });

  it('tells change forms from sign-ups and sign-ins', () => {
    page(`<form>
      <input id="a" type="password" value="x">
      <input id="b" type="password" autocomplete="new-password" value="y">
      <input id="c" type="password" autocomplete="new-password" value="y">
      <input id="d" type="password" value="x">
    </form>`);
    const [a, b, c, d] = ['#a', '#b', '#c', '#d'].map(input) as HTMLInputElement[];
    expect(
      changeFields([a as HTMLInputElement, b as HTMLInputElement, c as HTMLInputElement]),
    ).toEqual({ current: a, next: b, confirm: c });
    // A sign-up: a new password and its copy, nothing current.
    expect(changeFields([b as HTMLInputElement, c as HTMLInputElement])).toBeNull();
    // A sign-in, or a sign-up without hints.
    expect(changeFields([a as HTMLInputElement])).toBeNull();
    expect(changeFields([a as HTMLInputElement, d as HTMLInputElement])).toBeNull();
  });

  it('ignores forms without a typed password', () => {
    page(`<form><input id="user" value="x"><input type="password"></form>`);
    expect(typedIn(input('#user').form as HTMLFormElement, all)).toBeNull();
  });

  it('reads only passwords the user put in', () => {
    page(`<form>
      <input id="user" type="email" value="bob@example.com">
      <input id="typed" type="password" autocomplete="current-password" value="hunter2">
      <input id="set" type="password" autocomplete="new-password" value="guess">
    </form>`);
    const form = input('#user').form as HTMLFormElement;
    expect(typedIn(form, all)?.password).toBe('guess');
    expect(typedIn(form, (field) => field.id === 'typed')).toEqual({
      username: 'bob@example.com',
      password: 'hunter2',
    });
    expect(typedIn(form, () => false)).toBeNull();
  });
});

describe('filling', () => {
  it('sets the value and tells the page', () => {
    page(`<input id="user">`);
    const field = input('#user');
    const seen = vi.fn();
    field.addEventListener('input', () => seen(field.value));
    fill(field, 'alice');
    expect(field.value).toBe('alice');
    expect(seen).toHaveBeenCalledWith('alice');
  });
});

describe('a sign-in form that came back', () => {
  /** jsdom has no layout: give every field a place in the window. */
  const placed = () => {
    for (const input of document.querySelectorAll('input')) {
      const rect = { left: 10, top: 10, width: 200, height: 30, right: 210, bottom: 40 };
      input.getBoundingClientRect = () => ({ ...rect, x: 10, y: 10, toJSON: () => rect });
    }
  };

  it('is found with an empty password, for the same or no username', () => {
    page(`<form><input id="user" value="Alice"><input id="pass" type="password"></form>`);
    placed();
    expect(signInFormAgain(document, ' alice ')).toBe(input('#pass'));
    input('#user').value = '';
    expect(signInFormAgain(document, 'alice')).toBe(input('#pass'));
  });

  it('is not one for another username, or with a password in it', () => {
    page(`<form><input id="user" value="bob"><input id="pass" type="password"></form>`);
    placed();
    expect(signInFormAgain(document, 'alice')).toBeNull();
    input('#user').value = 'alice';
    input('#pass').value = 'kept';
    expect(signInFormAgain(document, 'alice')).toBeNull();
  });

  it('is not a page without a sign-in form', () => {
    page(`<form><input type="password" autocomplete="new-password"></form><p>Welcome</p>`);
    placed();
    expect(signInFormAgain(document, 'alice')).toBeNull();
  });
});

describe('the first step of a two-step sign-in', () => {
  const at = (path: string) => window.history.replaceState(null, '', path);

  afterEach(() => {
    at('/');
  });

  it('is a username field marked for passkeys or as the username', () => {
    // Google: the email alone, the password on the next page.
    page(`<form action="/v3/signin/challenge">
      <input id="google" type="email" name="identifier" autocomplete="username webauthn">
    </form>
    <div><input id="ms" type="email" name="loginfmt" autocomplete="username"></div>`);
    expect(isSignInStep(input('#google'))).toBe(true);
    expect(isSignInStep(input('#ms'))).toBe(true);
  });

  it('is an email field on a form or page that says it signs in', () => {
    page(`<form id="loginForm"><input id="a" type="email" name="email"></form>
      <form action="https://shop.example/users/sign_in"><input id="b" type="email"></form>
      <form action="/ap/signin"><input id="c" type="text" name="email"></form>`);
    expect(isSignInStep(input('#a'))).toBe(true);
    expect(isSignInStep(input('#b'))).toBe(true);
    expect(isSignInStep(input('#c'))).toBe(true);
    page(`<div><input id="d" type="email" name="email"></div>`);
    expect(isSignInStep(input('#d'))).toBe(false);
    at('/login');
    expect(isSignInStep(input('#d'))).toBe(true);
  });

  it('is the one field of a form sent with Next, Continue or Sign in', () => {
    for (const label of ['Next', 'Continue →', 'Sign in', 'Далее', 'Keyingi']) {
      page(`<form><input id="email" type="email" name="email"><button>${label}</button></form>`);
      expect(isSignInStep(input('#email')), label).toBe(true);
    }
  });

  it('is not an email field for something else', () => {
    const others = [
      // A newsletter.
      `<form action="/newsletter"><input id="email" type="email" autocomplete="email"><button>Next</button></form>`,
      `<form class="subscribe-form"><input id="email" type="email" name="email"><button>Subscribe</button></form>`,
      // A sign-up, even one that marks the field as the username.
      `<form id="signUpForm"><input id="email" type="email" autocomplete="username"><button>Continue</button></form>`,
      `<form><input id="email" type="email" autocomplete="username">
        <input type="password" autocomplete="new-password"></form>`,
      // A lost password, even with the field marked as the username.
      `<form action="/forgot-password"><input id="email" type="email" autocomplete="username"><button>Send link</button></form>`,
      // A search, a checkout, a contact form, or a form with more to fill in.
      `<form action="/search"><input id="email" type="text" name="user"><button>Next</button></form>`,
      `<form action="/checkout/contact"><input id="email" type="email" name="email"><button>Continue</button></form>`,
      `<form><input id="email" type="email" name="email"><input name="name"><button>Next</button></form>`,
      // Only a class that has "log" and "in" in it.
      `<form class="modal-dialog inline"><input id="email" type="email" name="email"><button>Send</button></form>`,
      // A plain email field anywhere.
      `<div><input id="email" type="email" name="email"></div>`,
    ];
    for (const html of others) {
      page(html);
      expect(isSignInStep(input('#email')), html).toBe(false);
    }
  });

  it('goes by the path a form is sent to, not where to go after signing in', () => {
    page(`<form action="/Account/Login?ReturnUrl=%2Fcheckout"><input id="a" type="email" autocomplete="username"></form>
      <form action="/Account/Login?ReturnUrl=%2Fcheckout"><input id="b" type="email" name="email"></form>
      <form action="/signin?continue=%2Fsearch"><input id="c" type="email" name="email"></form>
      <form action="/login?next=/account/subscriptions"><input id="d" type="email" name="email"></form>`);
    for (const id of ['#a', '#b', '#c', '#d']) expect(isSignInStep(input(id)), id).toBe(true);
  });

  it('takes a field marked as the username for a sign-in on a form for something else', () => {
    // Signing in on the way to paying.
    page(
      `<form action="/checkout"><input id="email" type="email" autocomplete="username"><button>Continue</button></form>`,
    );
    expect(isSignInStep(input('#email'))).toBe(true);
  });

  it('is not a newsletter form on a sign-in page', () => {
    for (const [path, label] of [
      ['/login', 'Subscribe'],
      ['/auth/login', 'Подписаться'],
      ['/kirish', 'Obuna boʻlish'],
    ] as const) {
      at(path);
      page(
        `<form class="footer-form"><input id="email" type="email" name="email"><button>${label}</button></form>`,
      );
      expect(isSignInStep(input('#email')), `${path} ${label}`).toBe(false);
    }
  });

  it('is not a newsletter outside a form on a sign-in page, by its button', () => {
    for (const label of ['Subscribe', 'Подписаться']) {
      at('/auth/login');
      page(`<footer><div class="widget">
        <div><input id="email" type="email" name="email"></div><button>${label}</button>
      </div></footer>`);
      expect(isSignInStep(input('#email')), label).toBe(false);
    }
  });

  it('is still a sign-in step outside a form with its Next button, or a link under it', () => {
    at('/auth/login');
    page(`<div><div><input id="email" type="email" name="email"></div><button>Next</button>
      <a href="/signup">Create account</a></div>`);
    expect(isSignInStep(input('#email'))).toBe(true);
  });

  it('takes no button from a box with other fields in it', () => {
    at('/login');
    page(`<header><input name="q" type="text"><button>Search</button>
      <div><input id="email" type="email" name="email"></div></header>`);
    expect(isSignInStep(input('#email'))).toBe(true);
  });

  it('is not a field of a form with a password: that one offers the login anyway', () => {
    page(`<form action="/login">
      <input id="user" autocomplete="username"><input id="pass" type="password">
    </form>`);
    expect(isSignInStep(input('#user'))).toBe(false);
    expect(loginFieldsFor(input('#user'))?.password).toBe(input('#pass'));
  });
});
