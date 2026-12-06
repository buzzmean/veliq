# Ресурсы интерфейса

- `tokens/tokens.json` задаёт цвета, отступы и типографику сайта.
- `icons/sprite.svg` содержит исходные SVG-иконки.
- `components.css`, `charts.js` и `fonts/` содержат общие ресурсы.
- [Ресурсы бренда](../brand/README.md) используются для экспорта логотипов и значков.

Обновить ресурсы сайта из корня репозитория:

```sh
python3 design/tools/build-tokens.py
```

Рабочий интерфейс Windows находится в [apps/desktop](../apps/desktop/).
Порядок обновления страниц описан в [документации сайта](../website/README.md).
