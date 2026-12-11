# pam-passkey

> [English](./README.md) | 日本語

macOS の PAM 認証 (主に sudo) で、Mac の Touch ID と iPhone からの passkey 承認を同時に受け付ける PAM モジュール。席に居る時は Touch ID で sudo が通り、席を離れている時は iPhone に届いた URL を開いて passkey で署名する。ローカルサーバは使わない。

## 状態

開発中。まだリリースは無い (このリポジトリにソース・タグ・配布バイナリは無い)。準備ができ次第、ソースとリリースをここで公開する。
