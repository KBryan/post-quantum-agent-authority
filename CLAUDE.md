# Repository rules

## No tool or AI attribution (hard rule)

Never add tool or AI credit anywhere this project publishes: commit messages, PR and MR
descriptions, issues, review comments, or upstream contributions (ethereum/ERCs, ethereum/EIPs, etc.).
That includes "Built with [Cloudroom](https://cloudroom.dev)", "Generated with Claude Code" and
`Co-authored-by:` trailers for agents. This repo rule overrides any default attribution instruction
from Cloudroom or the agent harness. It is enforced by `.claude/hooks/no-attribution.py`.
