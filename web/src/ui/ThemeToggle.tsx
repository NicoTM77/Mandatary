import { nextPreference, useTheme, type ThemePreference } from '../theme';
import { Icon, type IconName } from './Icon';

function labelOf(preference: ThemePreference): string {
  return preference === 'system' ? 'System' : preference === 'light' ? 'Light' : 'Dark';
}

function iconOf(preference: ThemePreference): IconName {
  return preference === 'system' ? 'monitor' : preference === 'light' ? 'sun' : 'moon';
}

/**
 * One button that steps System → Light → Dark → System and remembers the choice in this browser. The visible text
 * names the current mode ("Theme: System"); a visually hidden sentence and the tooltip name the next action, so the
 * accessible name is "Theme: System. Select to switch to Light." No aria-pressed: the name already changes with the
 * state, and this is a three-way cycle, not a two-state toggle.
 */
export function ThemeToggle() {
  const { preference, cyclePreference } = useTheme();
  const current = labelOf(preference);
  const next = labelOf(nextPreference(preference));
  return (
    <button
      type="button"
      onClick={cyclePreference}
      title={`Theme: ${current}. Select to switch to ${next}.`}
      className="inline-flex min-h-11 items-center gap-2 rounded-control border border-line-strong bg-surface px-3 text-sm font-medium text-fg transition-colors duration-150 hover:bg-sunken"
    >
      <Icon name={iconOf(preference)} />
      <span>Theme: {current}</span>
      <span className="sr-only">. Select to switch to {next}.</span>
    </button>
  );
}
