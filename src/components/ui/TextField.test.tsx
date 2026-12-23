import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { TextField } from './TextField';

describe('a text field', () => {
  it('keeps its own hint or error in its description beside what the caller adds', () => {
    const field = (error?: string) => (
      <>
        <p id="warning">Other devices stop syncing.</p>
        <TextField label="Password" hint="Your own." error={error} aria-describedby="warning" />
      </>
    );
    const { rerender } = render(field());
    expect(screen.getByLabelText('Password')).toHaveAccessibleDescription(
      'Other devices stop syncing. Your own.',
    );
    rerender(field('Wrong password.'));
    expect(screen.getByLabelText('Password')).toHaveAccessibleDescription(
      'Other devices stop syncing. Wrong password.',
    );
  });
});
