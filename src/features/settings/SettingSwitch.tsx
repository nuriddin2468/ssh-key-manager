import { useId } from 'react';
import { Switch } from '@/components/ui/Switch';

/**
 * A settings row with a switch, its label and a hint under it, which also
 * says why the switch is off limits when `disabled`. While its change is
 * saved (`busy`) the switch ignores presses but stays enabled: a disabled
 * button would drop the keyboard focus.
 */
export function SettingSwitch({
  label,
  hint,
  checked,
  disabled,
  busy,
  onCheckedChange,
}: {
  label: string;
  hint: string;
  checked: boolean;
  disabled: boolean;
  busy: boolean;
  onCheckedChange: (checked: boolean) => void;
}) {
  const id = useId();
  return (
    <div className="flex min-h-[52px] items-center gap-3 px-4 py-2">
      <span className="flex min-w-0 flex-col">
        <span id={`${id}-label`} className="font-medium">
          {label}
        </span>
        <span id={`${id}-hint`} className="text-[12px] text-subtle">
          {hint}
        </span>
      </span>
      <span className="ml-auto flex shrink-0 items-center">
        <Switch
          aria-labelledby={`${id}-label`}
          aria-describedby={`${id}-hint`}
          checked={checked}
          disabled={disabled}
          aria-busy={busy || undefined}
          onCheckedChange={(next) => {
            if (!busy) onCheckedChange(next);
          }}
        />
      </span>
    </div>
  );
}
