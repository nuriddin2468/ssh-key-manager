# SSH Key Manager

## UI work

UI work is any change people see or hear: the desktop app (`src/`), the Android app
(`mobile/android`), the browser extension (`extension/`), and their text in English,
Russian and Uzbek. Do it with the `design` plugin's skills:

1. `design:design-system` before a new screen, component or pattern: build it from the
   existing tokens and components, and extract a shared one when two places need it.
2. `design:ux-copy` for every new or changed string, in all three languages, with the
   terms each app already uses.
3. `design:accessibility-review` and `design:design-critique` on screenshots of the
   result (the desktop in the preview's mock backend, Android on an emulator), in light and
   dark, and in the longest language. Fix what they find before the pull request.

Done when the pull request says which of these skills ran and what changed because of
them.

### Text

Short, in every language:

- A hint is one short sentence, about 80 characters.
- Leave out what the title, the status or the button beside it already says.
- How it works inside goes under "More" (`src/components/ui/More.tsx`), or nowhere.
- Always say what can lose data or access, and what can't be undone, but briefly. Never
  put it under "More".
- An error says what happened and what to do.
