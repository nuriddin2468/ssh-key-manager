import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it } from 'vitest';
import '@/i18n';
import { More } from './More';

it('shows the rest on request and hides it again, saying what it is about', async () => {
  const user = userEvent.setup();
  render(<More about="Vault file">Nothing is lost.</More>);
  const more = screen.getByRole('button', { name: 'More: Vault file' });
  expect(more).toHaveAttribute('aria-expanded', 'false');
  expect(screen.queryByText('Nothing is lost.')).not.toBeInTheDocument();
  await user.click(more);
  expect(more).toHaveAttribute('aria-expanded', 'true');
  expect(screen.getByText('Nothing is lost.')).toHaveAttribute(
    'id',
    more.getAttribute('aria-controls'),
  );
  expect(more).toHaveFocus();
  await user.click(more);
  expect(screen.queryByText('Nothing is lost.')).not.toBeInTheDocument();
});
