# Eternal

[English](README.md)

> この文書は[英語版](README.md)の日本語訳です。内容に差異がある場合は英語版を正とします。

AIエージェント向けサービスの共通インフラ・デプロイ管理基盤。

Eternalは、プロダクトの開発リポジトリから独立して、運用者が管理する稼働環境を管理します。自前の計算資源と必要なクラウドサービスを組み合わせ、従量課金を発生させない運用を目指します。

> [!IMPORTANT]
> ChronosGraph v3.3.1とNexus v3.0.0のデプロイ定義を実装しています。Remote ingressは厳格なManifest、読み取り専用Plan、読み取り専用Cloudflare Discovery、隔離FixtureのLifecycle検証に対応しています。Create-only Host準備、論理IDと物理Hostの対応、短期のOwner確認Target Evidence、読み取り専用Gateway Binding Planも実装済みですが、Host上では未検証です。Evidence再検証を組み込んだForwarding Apply経路と信頼できる隔離実行境界がないため、Forwardingは停止中です。恒久・無人Forwardingも停止中です。Cloudflare変更、Origin起動、TLS操作、実環境Lifecycleも停止しています。検証結果はCommitごとに記録します。詳細は[検証記録](docs/verification.md)を参照してください。サービスのデプロイ、成果物のビルド、クラウドリソース管理、CIの有効化は行っていません。実環境での操作には個別のOwner承認が必要です。

## このリポジトリの使い方

まず[アーキテクチャ](docs/architecture.md)と[費用ポリシー](policies/cost-policy.yaml)を確認してください。運用者はホストローカルの設定ファイルと承認記録を用意し、`bin/eternalctl`で操作します。詳細は[運用手順](docs/operations.md)を参照してください。

| サービス | 実行方式 | 状態 | 運用手順 |
| --- | --- | --- | --- |
| ChronosGraph v3.3.1（最初のPilot） | Docker Compose（固定コミットからローカルビルド） | 選択したオフライン検証を記録・未デプロイ | [ChronosGraph](docs/operations/chronos-graph.md) |
| Nexus v3.0.0 | systemd unit（固定リリースを`npm ci`でビルド） | 選択したオフライン検証を記録・未デプロイ・#392確認待ち | [Nexus](docs/operations/nexus.md) |

```bash
bin/eternalctl policy-check
bin/eternalctl chronos-graph --config /etc/eternal/chronos-graph.env preflight
make test   # オフラインのFixture・契約テスト
```

## ドキュメント

| 目的 | 参照先 |
| --- | --- |
| 技術的な責務境界・不変条件 | [SPEC.md](SPEC.md) |
| アーキテクチャとリポジトリの責務 | [Architecture](docs/architecture.md) |
| 費用ポリシー | [Cost policy](policies/cost-policy.yaml) |
| 運用手順 | [Operations](docs/operations.md) |
| 検証記録 | [Verification](docs/verification.md) |
| AIエージェント向け指示 | [AGENTS.md](AGENTS.md) |
| インフラ定義 | [terraform/](terraform/) |
| サービスのデプロイ定義 | [deployments/](deployments/) |

## 開発

Python 3.12以上（標準ライブラリのみ）と、Composeの静的検査用のDocker Composeが必要です。`make test-root`にはDocker daemonの稼働と、指定イメージの事前キャッシュも必要です（`--pull never`）。`make lint`には`uvx`と`npx`が必要です。`make test`、`make test-root`、`make lint`を実行します。featureブランチで作業し、[yohiドキュメント標準](https://github.com/yohi/.github/blob/master/docs/documentation-architecture.md)に従います。共通CI/CDは[中央の導入ガイド](https://github.com/yohi/.github/blob/master/docs/shared-ci-cd-adoption.md)に従います。現時点では共通Workflowを有効化していません。

## ライセンス

[LICENSE](LICENSE)を参照してください。
