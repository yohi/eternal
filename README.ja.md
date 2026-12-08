# Eternal

[English](README.md)

AIエージェント向けサービスの共通インフラ・デプロイ管理基盤。

Eternalは、プロダクトの開発リポジトリから独立して、運用者が管理する稼働環境を管理します。自前の計算資源と必要なクラウドサービスを組み合わせ、従量課金を発生させない運用を目指します。

> [!IMPORTANT]
> 現在は初期雛形のみです。サービスのデプロイ、クラウドリソース管理、費用制約の実装、CIの有効化はまだ行っていません。

> この文書は[英語版](README.md)の日本語訳です。内容に差異がある場合は英語版を正とします。

## このリポジトリの使い方

まず[アーキテクチャ](docs/architecture.md)と[費用ポリシー](policies/cost-policy.yaml)を確認してください。個別サービスの構成を追加する前に、上流リリース、対象環境、認可境界、永続化要件、課金条件を特定します。

最初のデプロイ候補はChronosGraphです。NexusはLocal-firstを維持し、Remote Accessを追加する場合も上流のWorktree分離と認可制約を維持します。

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
