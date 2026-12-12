# CatPhish docs

## Using CatPhish

- [How it works](./how-it-works.md): what gets checked, how the verdict is reached, and what CatPhish keeps.
- [Browser extension](../extension/README.md): scanning straight from Gmail.
- [Privacy policy](https://catphish-22592.northcentralus.cloudapp.azure.com/privacy)

## Running your own

- [Self-hosting](./self-hosting.md): local setup, configuration, the AI analyst, threat-intel keys and OCR.
- [VM deploy with Docker and Caddy](../deploy/README.md)
- [Forward-to-scan email](../deploy/forward-to-scan.md)
- [Hugging Face Spaces](../deploy/huggingface.md) and [Render](../deploy/render.md), the free hosts tried before the Azure VM.

## Contributing

- [CONTRIBUTING.md](../CONTRIBUTING.md): what's welcome and how a PR gets merged.
- [SECURITY.md](../SECURITY.md): the trust model and how to report a vulnerability.
- Measuring a change: `python -m tools.benchmark CORPUS` reports how many phish a corpus catches and how many clean messages it flags. CORPUS is a folder with `phish/` and `legit/` subfolders of `.eml` or `.txt` files.
