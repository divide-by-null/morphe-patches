# Mattermost KGB Patch

Цепочка Russian Trusted Root CA зашивается в Mattermost.

- `0001-gosuslugi-trust-anchors.patch` - тот же патч как git-патч для сборки из исходников mattermost-mobile v2.47.0.
- `gosuslugi-fullchain/` - исходные PEM-сертификаты цепочки.

Проверено боем на [`Mattermost-unsigned.apk` v2.47.0.](https://github.com/mattermost/mattermost-mobile/releases/download/v2.47.0/Mattermost-unsigned.apk)
