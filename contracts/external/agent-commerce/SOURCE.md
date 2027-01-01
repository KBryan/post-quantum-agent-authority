Unmodified upstream files, used by `research/ens-native-commerce`. Licences as stated in each file; the ENS contracts are MIT.

| Folder | Origin |
|---|---|
| `erc8107/` | `assets/erc-8107/contracts` of ethereum/ERCs at `8f62dd9d07626de0d629569d36c2fe2d427496bb`. `contracts/external/erc8107` holds an older revision, which other tests use |
| `erc8448/` | `assets/erc-8448/implementation/src` at the same commit |
| `erc8001/` | `assets/erc-8001/contracts` of ethereum/ERCs#2258 at `0b1b0541615ed4b5387bb12343f04576329ad293` (open, not merged). The published file signs under the domain name `ERC-8001-Core`, where the standard says `ERC-8001` |
| `ens/*.json` | `abi` and `bytecode` of the artifacts in `@ensdomains/ens-contracts@1.6.2` (npm, sha256 of the archive `ad99adf033f29e367ff1b9c7a59b892f6eb2872d686bc8872f7bfe93fde55ab1`) |

`research/ens-native-commerce/baseline.sh` compares the ERC-8107 and ERC-8448 files with upstream.
