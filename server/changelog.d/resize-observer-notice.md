### Fixed: choosing a filter no longer counts as a browser error

- Browsers send a harmless notice ("ResizeObserver loop completed with undelivered notifications") when a list changes its size. The console reported it as an error each time, so the browser error alert counted noise. It is left out now; every error thrown by code is still reported.
- Docs: none (the alert and its meaning are unchanged)
