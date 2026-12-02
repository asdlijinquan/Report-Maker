# AttributionReport Report Maker

一个基于官方 v1.2 报告模板（`../report-skills/assets/溯源分析报告模板v1.2-简版.docx`）自动生成归因溯源分析 Word 报告（`.docx`）的 Python 工具。脚本在保留官方模板页眉 Logo、页脚页码、A4 版式、公文字体样式（黑体/楷体/仿宋/方正小标宋）、自动目录及双线概览表的基础上，结合 JSON 配置和事件目录中的分析素材生成正式交付文档。

## 目录
- `normal_attribution_report.py`：主脚本，基于 v1.2 官方模板生成溯源分析报告。
- `normal_attribution_report.example.json`：v1.2 模板对应的示例配置文件。
- `normal_report_test.docx`：基于示例配置生成的测试样例文档。

## 功能
- 直接加载 `溯源分析报告模板v1.2-简版.docx`，自动替换页眉事件标题并保留中国移动 Logo 与页脚页码
- 自动生成封面、自动更新目录（Word 打开时自动刷新页码）、12 项概览表（含攻击者数量与受害者数量）
- 严格遵循 v1.2 正文结构：`一、概述` → `二、溯源详细过程`（总体思路 + 总体攻击路径图 + 三阶段分析，每阶段含 `1.阶段目标`、`2.分析过程`【`（1）情报分析`、`（2）日志分析`】、`3.特征总结`）→ `三、溯源分析结论` → `附件一 IOC信息` / `附件二 攻击者数量与列表` / `附件三 受害者数量与列表`（可选 `附件四 参考情报来源`）
- 自动扫描事件目录中的常见素材：
  - 总体攻击路径图（`*攻击路径*.png` / `*attack_path*.png`）
  - 路径关系 JSON（`*路径*.json` / `*path*.json` / `*graph*.json`）
  - IOC 文本（`*域名*.txt` / `*ioc*.txt` / `*线索*.txt`）
  - 受害者/访问次数 CSV（最近修改的 `*.csv`）
  - 情报与日志证据截图（`*.png` / `*.jpg`）
- 向下兼容旧版配置文件中的 `process` 字段（未拆分 `intel_analysis` / `log_analysis` 时自动回退映射）

## 依赖
- Python 3.9+
- `python-docx`

安装依赖：
```powershell
pip install python-docx
```

## 使用方法

### 生成报告
在事件目录中运行（默认自动查找 `../report-skills/assets/溯源分析报告模板v1.2-简版.docx`）：
```powershell
python normal_attribution_report.py --root <event_dir> --config report_config.json
```

也可以显式指定模板和输出路径：
```powershell
python normal_attribution_report.py `
  --root <event_dir> `
  --config report_config.json `
  --template ..\report-skills\assets\溯源分析报告模板v1.2-简版.docx `
  --output <event_dir>\溯源分析报告.docx
```

参数说明：
- `--root`：事件资料目录，默认当前目录
- `--config`：JSON 配置文件，可选；未提供时使用内置默认值并自动推断常见素材
- `--template`：基础 `.docx` 模板路径，可选；未提供时自动查找 `溯源分析报告模板v1.2-简版.docx`
- `--output`：输出 `.docx` 路径，可选；默认保存为 `<root>/<report_title>.docx`

### 生成示例配置
```powershell
python normal_attribution_report.py --init-config normal_attribution_report.example.json
```

## 配置说明
配置文件是一个 JSON 对象，支持以下字段：
- **基础与封面/页眉元数据**：
  - `event_name`：事件名称（用于封面主标题、页眉、正文标题与概览表）
  - `report_title`：文档名称（留空则自动生成 `<event_name>溯源分析报告`）
  - `body_title`：正文顶部标题（留空则自动生成，如 `<event_name>攻击溯源报告`）
  - `cover_subtitle`：封面副标题，默认 `溯源分析报告`
  - `cover_date`：封面年月（如 `2026年6月`；留空则从 `complete_date` 自动推导）
  - `department`：部门名称，默认 `网络事业部`
  - `header_text`：页眉文字（留空则自动生成 `中国移动<department><event_name>溯源报告`）
- **概览表字段（12 项）**：
  - `owner`（负责人）、`reviewer`（审核人）、`complete_date`（完成时间）
  - `event_time`（事件时间）、`event_type`（事件类型）、`event_source`（事件来源）
  - `prior_scenario`（先验场景）、`posterior_scenario`（后验场景）
  - `attacker_count`（攻击者数量，留空则按 `attackers` 自动统计）
  - `victim_count`（受害者数量，留空则按 `victims` / CSV 自动统计）
- **正文内容**：
  - `summary`：一、概述（支持字符串或段落数组）
  - `threat_background`：可选威胁背景补充段落
  - `key_findings`：可选关键发现列表
  - `methodology`：二、溯源详细过程的总体溯源思路
  - `attack_path_description`：总体攻击路径图说明文字
  - `analysis_sections`：分阶段分析数组（默认对应 v1.2 三阶段）：
    - `title`：阶段标题（如 `第一阶段——初始线索分析`）
    - `objective`：`1.阶段目标`
    - `intel_analysis`：`2.分析过程` → `（1）情报分析`（字符串或数组）
    - `log_analysis`：`2.分析过程` → `（2）日志分析`（字符串或数组）
    - `summary`：`3.特征总结`（字符串或数组）
    - `intel_images` / `intel_image_keywords`：插入情报分析子节的截图路径或匹配关键词
    - `log_images` / `log_image_keywords`：插入日志分析子节的截图路径或匹配关键词
    - `process` / `images` / `image_keywords`：旧版兼容字段
  - `conclusion`：三、溯源分析结论（含归因判断、置信度与证据限制）
  - `confidence` / `attribution_subject`：置信度与归因主体（用于默认结论兜底）
  - `recommendations`：可选处置建议列表
  - `references`：可选参考情报来源列表（非空时生成 `附件四 参考情报来源`）
- **附件与格式选项**：
  - `ioc`：IOC 列表（支持字符串或 `{value, type, role, source}` 对象）
  - `attackers`：攻击者 IP/域名列表
  - `victims`：受害者 IP/域名列表
  - `detailed_tables`：布尔值，默认 `false`（遵循 v1.2 简版两列表格；设为 `true` 时附件一/三展开多列详情表）
- **素材路径（`artifacts`）**：
  - `attack_path_image`、`path_graph_json`、`ioc_text`、`victim_count_csv`、`evidence_images`

## 示例
```powershell
python normal_attribution_report.py --root . --config normal_attribution_report.example.json --output normal_report_test.docx
```
