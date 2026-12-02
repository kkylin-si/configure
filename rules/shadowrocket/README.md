# Mihomo to Shadowrocket List Converter

利用 GitHub Actions 自动从 `main` 分支的 [rules/shadowrocket/list_urls.yaml](list_urls.yaml) 读取 Mihomo 规则列表 URL，下载并转换为 Shadowrocket `RULE-SET` 列表格式后发布到仓库的 `list` 分支。

## 仓库结构

- `main` 分支：存放转换程序、配置文件和 GitHub Actions 工作流
  - [rules/shadowrocket/list_urls.yaml](list_urls.yaml)：配置输出文件名与上游 Mihomo 列表 URL 的映射
  - [rules/shadowrocket/scripts/convert.py](scripts/convert.py)：下载、解析、转换、去重与排序脚本
  - [.github/workflows/shadowrocket-lists.yml](../../.github/workflows/shadowrocket-lists.yml)：自动转换并推送至 `list` 分支的 GitHub Actions 工作流
  - [rules/shadowrocket/tests/test_convert.py](tests/test_convert.py)：单元测试与样本文件集成测试
  - [rules/shadowrocket/tests/fixtures/](tests/fixtures/) & [rules/shadowrocket/tests/local_test_urls.yaml](tests/local_test_urls.yaml)：内置样本规则与本地验证配置
- `list` 分支：由 GitHub Actions 自动生成并维护，仅包含转换后的 Shadowrocket `.list` 文件

## `list_urls.yaml` 配置说明

`key` 对应 `list` 分支中生成的文件路径（支持子目录，如 `shadowrocket/AI.list`），`value` 为上游 Mihomo 规则文件的下载 URL（推荐在 `list_urls.yaml` 中使用 YAML 多行块标量 `|`，每行一个 URL；同时兼容 YAML 数组 `- URL` 或单行写法）。

多个 URL 配置在同一个 `key` 下时，会自动合并、去重并排序：

```yaml
AI.list: |
  https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/openai.list
  https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/anthropic.list
  https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ai-!cn.list

azure.list: |
  https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/azure.list

aws.list: |
  https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/aws.list

google.list: |
  https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/google.list
```

> 请使用文件的 **Raw 直链**（如 `https://raw.githubusercontent.com/...`），不要填写 GitHub 网页浏览链接。

## 规则转换说明

自动识别并兼容 Mihomo 纯文本（`domain` / `ipcidr`）、`classical` 格式以及 YAML rule-provider（`payload:` / `rules:`）：
- **自动兼容两种常见的 `geoip` / `rule-providers` 写法**：
  - **情况 A（纯文本 CIDR/域名）**：如 `8.8.4.4/32`、`2001:4860::/32`、`+.openai.com`
  - **情况 B（`classical` 前缀写法）**：如 `IP-CIDR,8.8.4.4/32`、`IP-CIDR,2001:4860::/32`（缺少 `no-resolve` 或将 IPv6 写作 `IP-CIDR`，或包含多余策略动作如 `,PROXY` / `,DIRECT`），均会自动识别 IPv4/IPv6 并规范化为 Shadowrocket 格式且补齐 `,no-resolve`、剔除策略动作。

| Mihomo 格式 | Shadowrocket 输出格式 |
| :--- | :--- |
| `example.com` | `DOMAIN,example.com` |
| `+.example.com` | `DOMAIN-SUFFIX,example.com` |
| `.example.com` | `DOMAIN-WILDCARD,*.example.com` |
| `*.example.com` / `*foo*.example.com` | `DOMAIN-WILDCARD,*.example.com` |
| `1.2.3.0/24` / `1.2.3.4` | `IP-CIDR,1.2.3.0/24,no-resolve` / `IP-CIDR,1.2.3.4/32,no-resolve` |
| `2001:4860::/32` / `2001:4860::1` | `IP-CIDR6,2001:4860::/32,no-resolve` / `IP-CIDR6,2001:4860::1/128,no-resolve` |
| `DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `DOMAIN-WILDCARD` / `DOMAIN-REGEX` / `URL-REGEX` / `USER-AGENT` / `IP-CIDR` / `IP-CIDR6` / `IP-ASN` / `GEOIP` / `PROTOCOL` | 保留并标准化为 Shadowrocket 规则 |
| `DST-PORT,443` | `DEST-PORT,443` |
| 其他 Mihomo 独有规则（如 `PROCESS-NAME`、`GEOSITE`、`RULE-SET`） | 自动跳过并记录 warning |

## GitHub Actions 触发与使用

1. 工作流将在以下情况自动运行：
   - 推送更新 `main` 分支上的 `rules/shadowrocket/list_urls.yaml`、`rules/shadowrocket/scripts/**`、`rules/shadowrocket/requirements.txt` 或 `.github/workflows/shadowrocket-lists.yml`
   - 每天 UTC 04:00（北京时间 12:00）定时同步上游规则
   - 在 GitHub Actions 页面点击 **Run workflow** 手动触发
2. 转换后的文件不包含时间戳；当上游内容没有变化时会自动跳过提交。

## Shadowrocket 配置示例

在 Shadowrocket 配置文件的 `[Rule]` 段中通过 `RULE-SET` 引用 `list` 分支的 Raw 文件：

```ini
[Rule]
RULE-SET,https://raw.githubusercontent.com/kkylin-si/configure/list/AI.list,PROXY
RULE-SET,https://raw.githubusercontent.com/kkylin-si/configure/list/azure.list,PROXY
RULE-SET,https://raw.githubusercontent.com/kkylin-si/configure/list/aws.list,PROXY
RULE-SET,https://raw.githubusercontent.com/kkylin-si/configure/list/google.list,PROXY
```

## 本地测试

安装依赖并运行单元测试：

```bash
cd rules/shadowrocket
pip install -r requirements.txt
python3 -m unittest discover -s tests -v
```

在仓库根目录使用内置样本文件在本地执行转换并输出到已被 `.gitignore` 忽略的 `rules/shadowrocket/output/` 目录查看转换效果：

```bash
python3 rules/shadowrocket/scripts/convert.py --config rules/shadowrocket/tests/local_test_urls.yaml --output rules/shadowrocket/output --allow-local
```

或按 [rules/shadowrocket/list_urls.yaml](list_urls.yaml) 从上游 URL 手动执行转换到本地目录：

```bash
python3 rules/shadowrocket/scripts/convert.py --config rules/shadowrocket/list_urls.yaml --output rules/shadowrocket/output
```
