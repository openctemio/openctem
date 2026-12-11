### Fixed: Create token says why nothing was created

- When the identity confirmation of Create token (sensor enrollment tokens) was cancelled, the reason was written at the end of the scrolling form, out of view, so the form looked as if nothing happened. It now shows above the buttons, as in every other dialog. A token created after the confirmation is shown once, as before (now covered by a test of the whole flow).
- Docs: none (bug fix)
