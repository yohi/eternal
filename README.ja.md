# Eternal

[English](README.md)

> この文書は[英語版](README.md)の日本語訳です。内容に差異がある場合は英語版を正とします。

AIエージェント向けサービスの共通インフラ・デプロイ管理基盤。

Eternalは、プロダクトの開発リポジトリから独立して、運用者が管理する稼働環境を管理します。自前の計算資源と必要なクラウドサービスを組み合わせ、従量課金を発生させない運用を目指します。

> [!IMPORTANT]
> 現在は初期雛形のみです。サービスのデプロイ、クラウドリソース管理、費用制約の実装、CIの有効化はまだ行っていません。

## このリポジトリの使い方

まず[アーキテクチャ](docs/architecture.md)と[費用ポリシー](policies/cost-policy.yaml)を確認してください。個別サービスの構成を追加する前に、上流リリース、対象環境、認可境界、永続化要件、課金条件を特定します。

ChronosGraph v3.3.1とNexus v3.0.0ではRemote MCP Pilotとバージョン固定の上流デプロイ契約がリリースされています。最初のデプロイ候補は引き続きChronosGraphです。いずれもEternalでのデプロイ適格性確認・実際の配置は未実施です。[ChronosGraph Pilot](docs/architecture.md#first-pilot-chronosgraph)と[Nexus連携](docs/architecture.md#nexus-integration)を参照してください。

## ドキュメント

| 目的 | 参照先 |
| --- | --- |
| 技術的な責務境界・不変条件 | [SPEC.md](SPEC.md) |
| アーキテクチャとリポジトリの責務 | [Architecture](docs/architecture.md) |
| 費用ポリシー | [Cost policy](policies/cost-policy.yaml) |
| AIエージェント向け指示 | [AGENTS.md](AGENTS.md) |
| インフラ定義 | [terraform/](terraform/) |
| サービスのデプロイ定義 | [deployments/](deployments/) |

## 開発

featureブランチで作業し、[yohiドキュメント標準](https://github.com/yohi/.github/blob/master/docs/documentation-architecture.md)に従います。共通CI/CDは[中央の導入ガイド](https://github.com/yohi/.github/blob/master/docs/shared-ci-cd-adoption.md)に従います。現時点では共通Workflowを有効化していません。

## ライセンス

[LICENSE](LICENSE)を参照してください。
