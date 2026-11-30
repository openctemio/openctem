### Changed: the pipeline snippets name CI v0.5.1

- The release table lists CI v0.5.1 as the latest CI runner, so the console's pipeline snippets and the website print v0.5.1. It fixes the GitHub Action `code-snippets` input (it now reaches the scanner) and is built with Go 1.27.4. The minimum stays v0.4.0, but CI v0.5.x needs platform v0.29.0 or later because older platforms refuse data-flow context.
- Docs: https://docs.openctem.io/scanning/ci-reference/
