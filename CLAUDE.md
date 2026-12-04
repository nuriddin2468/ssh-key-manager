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
