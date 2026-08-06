# AttributionReport Report Maker

一个用于生成归因溯源分析报告的 Python 脚本。该项目通过读取事件目录中的常见分析资料（IOC、路径关系、受害侧统计和证据截图），自动生成格式化的 Word 报告（`.docx`）。

## 目录
- `normal_attribution_report.py`：主脚本，生成溯源报告。
- `normal_attribution_report.example.json`：示例配置文件，用于初始化报告元数据。
- `normal_report_test.docx`：测试输出示例文档（如果存在）。

## 功能
- 可选配置文件驱动报告内容
- 自动扫描事件目录中的常见文件类型
  - 路径关系 JSON (`*.json`)
  - IOC 文本 (`*.txt`)
  - 受害者/访问次数 CSV (`*.csv`)
  - 证据截图 PNG (`*.png`)
- 生成包含封面、概览、分析流程、结论和附件的 Word 文档
- 支持自定义报告标题、部门、负责人、审阅人、事件信息、关键发现、结论和建议

## 依赖
- Python 3.9+
- `python-docx`

安装依赖：
```powershell
pip install python-docx
```

## 使用方法

### 生成报告
在事件目录中运行：
```powershell
python normal_attribution_report.py --root <event_dir> --config report_config.json
```

其中：
- `--root`：事件资料目录，默认当前目录
- `--config`：JSON 配置文件，可选；若未提供，将使用内置默认值并自动推断常见文件
- `--output`：输出 `.docx` 路径，可选；默认使用报告标题生成文件名并保存在根目录

### 生成示例配置
```powershell
python normal_attribution_report.py --init-config normal_attribution_report.example.json
```

该命令会在当前目录生成一个示例配置文件，便于编辑和定制报告内容。

## 配置说明
配置文件是一个 JSON 对象，支持以下字段：
- `event_name`：事件名称
- `report_title`：报告标题（若为空，则自动生成）
- `department`：部门
- `owner`：负责人
- `reviewer`：审核人
- `complete_date`：完成日期
- `event_time`：事件时间
- `event_type`：事件类型
- `event_source`：事件来源
- `prior_scenario`：先验场景
- `posterior_scenario`：后验场景
- `confidence`：置信度说明
- `attribution_subject`：归因主体
- `summary`：事件概述
- `threat_background`：威胁背景
- `key_findings`：关键发现列表
- `conclusion`：归因结论
- `recommendations`：处置建议列表
- `references`：参考来源列表
- `ioc`：自定义 IOC 列表
- `attackers`：攻击者线索列表
- `victims`：受害者线索列表
- `artifacts`：指定输入文件路径
  - `path_graph_json`
  - `ioc_text`
  - `victim_count_csv`
  - `evidence_images`
- `analysis_sections`：分阶段分析结构，可自定义每个阶段的标题、目标、过程、摘要和截图关键词

## 事件目录约定
脚本会在 `--root` 指定目录中查找以下内容：
- 路径关系 JSON：名称包含 `路径`, `path`, `graph` 的 `.json`
- IOC 文本：名称包含 `域名`, `ioc`, `线索` 的 `.txt`
- 受害者统计 CSV：最近修改的 `.csv`
- 证据截图：`.png` 文件，可根据关键词匹配插入分析章节

## 输出
生成的 Word 文档默认保存为：
`<report_title>.docx`

也可以通过 `--output` 指定完整输出路径。

## 示例
```powershell
python normal_attribution_report.py --root . --config normal_attribution_report.example.json --output report.docx
```

## 备注
- 如果未指定配置文件，脚本会使用内置默认配置并自动补全报告标题和完成日期。
- 执行前请确认事件目录中包含分析所需的文本、JSON、CSV 或 PNG 文件，以便生成更完整的报告。
