import type { ReactNode } from 'react';
import { Button } from './Button';

interface DangerButtonProps {
  loading?: boolean;
  disabled: boolean;
  onClick: () => void;
  children: ReactNode;
}

/** The button at a dialog's foot that takes something away for good. */
export function DangerButton(props: DangerButtonProps) {
  return (
    <Button variant="danger" size="lg" className="field border-critical-solid/40" {...props} />
  );
}
