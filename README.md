# morphe-patches

Морпэ-патчи для Android-приложений. Каждый патч — пакет `patches/src/main/kotlin/app/morphe/patches/<app>/`, все собираются в один `.mpp`-бандл. Git-патчи для сборки из исходников лежат в `<app>/<patch>/`.

## Релиз

Пуш тега `vX.Y.Z` в `main` запускает `.github/workflows/release.yml`: собирает и подписывает бандл (ключ — секрета `MORPHE_SIGNING_KEY`), обновляет `patches-bundle.json` / `patches-list.json`, публикует GitHub Release с ассетом `morphe-patches-X.Y.Z.mpp`.

Источник в Morphe Manager: `github.com/divide-by-null/morphe-patches` (ветка `main`, пререлизы выключены).