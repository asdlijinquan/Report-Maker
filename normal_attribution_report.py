"""
Reusable source-attribution report generator.

Usage:
  python normal_attribution_report.py --root <event_dir> --config report_config.json
  python normal_attribution_report.py --init-config report_config.example.json

The config file is optional. When omitted, the script tries to infer common
artifacts from the event directory, including:
  - path graph JSON, usually named like "路径.json"
  - IOC text, usually named like "域名.txt"
  - victim/request-count CSV, usually named like "_SELECT_*.csv"
  - PNG evidence screenshots
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
from copy import deepcopy
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from docx import Document
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor


DEFAULT_CONFIG: dict[str, Any] = {
    "event_name": "安全事件",
    "report_title": "",
    "department": "网络事业部",
    "owner": "",
    "reviewer": "",
    "complete_date": "",
    "event_time": "",
    "event_type": "网络攻击事件",
    "event_source": "平台告警、通联日志、威胁情报与人工分析",
    "prior_scenario": "待补充",
    "posterior_scenario": "待补充",
    "confidence": "中等置信度",
    "attribution_subject": "待研判攻击组织/攻击者",
    "summary": "",
    "threat_background": "",
    "methodology": (
        "总体溯源思路：以初始 IOC 为入口，结合告警日志、DNS 解析、NetFlow、"
        "路径关系和受害侧访问统计，逐步扩展攻击者基础设施、跳板节点和受影响资产，"
        "最终形成攻击路径与归因判断。"
    ),
    "key_findings": [],
    "conclusion": "",
    "recommendations": [
        "对确认的恶意 IP、域名、URL、样本哈希等 IOC 进行封禁、监测和历史回溯。",
        "排查关键通联节点对应资产，核验异常进程、计划任务、WebShell、代理隧道、挖矿组件和外联记录。",
        "对请求量或告警次数排名靠前的受害侧资产开展主机取证，并结合 DNS、代理、防火墙和 EDR 日志还原时间线。",
        "固化截图、查询条件、日志导出、样本和处置记录，作为复盘、协查和后续监测材料。",
    ],
    "references": [],
    "ioc": [],
    "attackers": [],
    "victims": [],
    "artifacts": {
        "path_graph_json": "",
        "ioc_text": "",
        "victim_count_csv": "",
        "evidence_images": [],
    },
    "analysis_sections": [
        {
            "title": "第一阶段：初始线索分析",
            "objective": "确认初始 IOC 是否存在访问、解析、告警或情报命中，并确定可扩展的分析入口。",
            "process": [],
            "summary": [],
            "image_keywords": ["线索", "domain", "域名"],
        },
        {
            "title": "第二阶段：通联与路径扩展",
            "objective": "围绕核心 IOC 检索通联、上一跳、下一跳和攻击路径，扩展攻击者基础设施和中转节点。",
            "process": [],
            "summary": [],
            "image_keywords": ["netflow", "路径", "attack"],
        },
        {
            "title": "第三阶段：告警与受害侧验证",
            "objective": "利用告警日志和访问统计验证扩展节点的威胁属性，并梳理受影响资产范围。",
            "process": [],
            "summary": [],
            "image_keywords": ["告警", "受害", "victim"],
        },
    ],
}


SAMPLE_CONFIG: dict[str, Any] = {
    "event_name": "2026-5月-APT-C-09（摩诃草）攻击事件",
    "department": "网络事业部",
    "owner": "XXX",
    "reviewer": "YYY",
    "complete_date": "2026/6/5",
    "event_time": "2026/5/18",
    "event_type": "APT攻击",
    "event_source": "外部威胁情报、平台告警、NetFlow、DNS解析与通联关系分析",
    "prior_scenario": "仿冒域名、疑似 C2 通信",
    "posterior_scenario": "APT 相关攻击基础设施活动",
    "confidence": "中高置信度",
    "attribution_subject": "APT-C-09（摩诃草）",
    "summary": "此处填写事件概述、发现时间、初始线索、扩展过程和影响范围。",
    "threat_background": "此处填写公开威胁情报背景、攻击组织别名、目标行业和典型手法。",
    "key_findings": [
        "此处填写关键发现 1。",
        "此处填写关键发现 2。",
    ],
    "conclusion": "此处填写归因结论，并说明置信度与证据限制。",
    "references": [
        "此处填写参考来源 URL 或报告名称。",
    ],
}


@dataclass
class ReportPaths:
    root: Path
    output: Path


def deep_merge(base: dict[str, Any], update: dict[str, Any]) -> dict[str, Any]:
    merged = deepcopy(base)
    for key, value in update.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(path: Path | None) -> dict[str, Any]:
    config = deepcopy(DEFAULT_CONFIG)
    if path:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        config = deep_merge(config, loaded)
    if not config["complete_date"]:
        config["complete_date"] = date.today().strftime("%Y/%m/%d")
    if not config["report_title"]:
        config["report_title"] = f"{config['event_name']}溯源分析报告"
    return config


def resolve_output(root: Path, config: dict[str, Any], output: str | None) -> Path:
    if output:
        out = Path(output)
        return out if out.is_absolute() else root / out
    safe_name = config["report_title"].replace("/", "-").replace("\\", "-")
    return root / f"{safe_name}.docx"


def find_first(root: Path, candidates: list[str] | str | None, suffix: str | None = None) -> Path | None:
    if not candidates:
        candidates = []
    if isinstance(candidates, str):
        candidates = [candidates]
    for item in candidates:
        p = root / item
        if p.exists():
            return p
    for item in candidates:
        for path in root.iterdir():
            if item.lower() in path.name.lower() and (suffix is None or path.suffix.lower() == suffix):
                return path
    return None


def find_path_graph(root: Path, config: dict[str, Any]) -> Path | None:
    configured = config["artifacts"].get("path_graph_json")
    return find_first(root, configured, ".json") or find_first(root, ["路径", "path", "graph"], ".json")


def find_ioc_text(root: Path, config: dict[str, Any]) -> Path | None:
    configured = config["artifacts"].get("ioc_text")
    return find_first(root, configured, ".txt") or find_first(root, ["域名", "ioc", "线索"], ".txt")


def find_victim_csv(root: Path, config: dict[str, Any]) -> Path | None:
    configured = config["artifacts"].get("victim_count_csv")
    found = find_first(root, configured, ".csv")
    if found:
        return found
    csv_files = sorted(root.glob("*.csv"), key=lambda p: p.stat().st_mtime, reverse=True)
    return csv_files[0] if csv_files else None


def find_images(root: Path, config: dict[str, Any], keywords: list[str] | None = None) -> list[Path]:
    configured = config["artifacts"].get("evidence_images", [])
    images: list[Path] = []
    for item in configured:
        found = find_first(root, item, ".png")
        if found and found not in images:
            images.append(found)
    if keywords:
        for path in sorted(root.glob("*.png")):
            if any(k.lower() in path.name.lower() for k in keywords) and path not in images:
                images.append(path)
    return images


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_domain(value: str) -> bool:
    if " " in value or "." not in value:
        return False
    return not value.startswith(".") and not value.endswith(".")


def read_iocs_from_text(path: Path | None) -> list[dict[str, str]]:
    if not path:
        return []
    rows: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw in path.read_text(encoding="utf-8-sig", errors="ignore").splitlines():
        value = raw.strip().strip(",;")
        if not value or value.lower() in {"ip", "domain", "域名"}:
            continue
        typ = "IP" if is_ip(value) else "域名" if is_domain(value) else "线索"
        if value not in seen:
            rows.append({"value": value, "type": typ, "role": "待研判", "source": path.name})
            seen.add(value)
    return rows


def read_path_edges(path: Path | None) -> list[tuple[str, str, str, str]]:
    if not path:
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    nodes = data.get("nodes", [])
    names = {node.get("id"): node.get("name", node.get("id", "")) for node in nodes}
    edges: list[tuple[str, str, str, str]] = []
    for line in data.get("lines", []):
        source = names.get(line.get("source"), line.get("source", ""))
        target = names.get(line.get("target"), line.get("target", ""))
        desc = line.get("attackDesc") or line.get("eventType") or "访问/通联"
        edges.append((line.get("time", ""), source, target, desc))
    return sorted(edges, key=lambda x: x[0])


def read_victim_counts(path: Path | None) -> list[tuple[str, str]]:
    if not path:
        return []
    rows: list[tuple[str, str]] = []
    with path.open("r", encoding="utf-8-sig", newline="", errors="ignore") as f:
        reader = csv.reader(f)
        next(reader, None)
        for row in reader:
            if len(row) >= 2 and row[0].strip():
                rows.append((row[0].strip(), row[1].strip()))
    return rows


def normalize_iocs(config: dict[str, Any], inferred: list[dict[str, str]]) -> list[dict[str, str]]:
    configured = config.get("ioc") or []
    rows: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in configured + inferred:
        if isinstance(item, str):
            item = {"value": item}
        value = str(item.get("value") or item.get("ioc") or "").strip()
        if not value or value in seen:
            continue
        rows.append(
            {
                "value": value,
                "type": item.get("type") or ("IP" if is_ip(value) else "域名" if is_domain(value) else "线索"),
                "role": item.get("role") or "待研判",
                "source": item.get("source") or item.get("evidence") or "配置/自动识别",
            }
        )
        seen.add(value)
    return rows


def set_run_font(run, size: int | float | None = None, bold: bool | None = None, color: str | None = None):
    run.font.name = "Microsoft YaHei"
    run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    if size is not None:
        run.font.size = Pt(size)
    if bold is not None:
        run.bold = bold
    if color:
        run.font.color.rgb = RGBColor.from_string(color)


def set_cell_shading(cell, fill: str):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = tc_pr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        tc_pr.append(shd)
    shd.set(qn("w:fill"), fill)


def set_cell_margins(cell, top=80, start=120, bottom=80, end=120):
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = tc_pr.first_child_found_in("w:tcMar")
    if tc_mar is None:
        tc_mar = OxmlElement("w:tcMar")
        tc_pr.append(tc_mar)
    for name, value in (("top", top), ("start", start), ("bottom", bottom), ("end", end)):
        node = tc_mar.find(qn(f"w:{name}"))
        if node is None:
            node = OxmlElement(f"w:{name}")
            tc_mar.append(node)
        node.set(qn("w:w"), str(value))
        node.set(qn("w:type"), "dxa")


def configure_document(doc: Document):
    section = doc.sections[0]
    section.page_width = Inches(8.5)
    section.page_height = Inches(11)
    section.top_margin = Inches(1)
    section.bottom_margin = Inches(1)
    section.left_margin = Inches(1)
    section.right_margin = Inches(1)
    section.header_distance = Inches(0.492)
    section.footer_distance = Inches(0.492)

    normal = doc.styles["Normal"]
    normal.font.name = "Microsoft YaHei"
    normal._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    normal.font.size = Pt(11)
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.10

    for style_name, size, color, before, after in [
        ("Heading 1", 16, "2E74B5", 16, 8),
        ("Heading 2", 13, "2E74B5", 12, 6),
        ("Heading 3", 12, "1F4D78", 8, 4),
    ]:
        style = doc.styles[style_name]
        style.font.name = "Microsoft YaHei"
        style._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = RGBColor.from_string(color)
        style.paragraph_format.space_before = Pt(before)
        style.paragraph_format.space_after = Pt(after)


def add_bullet(doc: Document, text: str):
    p = doc.add_paragraph(str(text), style="List Bullet")
    p.paragraph_format.space_after = Pt(4)


def add_number(doc: Document, text: str):
    p = doc.add_paragraph(str(text), style="List Number")
    p.paragraph_format.space_after = Pt(4)


def add_caption(doc: Document, text: str):
    p = doc.add_paragraph(str(text))
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(8)
    for run in p.runs:
        set_run_font(run, size=9, color="595959")


def add_picture(doc: Document, path: Path, caption: str = "", width: float = 6.3):
    if not path.exists():
        return
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = p.add_run()
    run.add_picture(str(path), width=Inches(width))
    if caption:
        add_caption(doc, caption)


def add_table(doc: Document, headers: list[str], rows: list[list[Any]], widths: list[float] | None = None):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    for idx, header in enumerate(headers):
        table.rows[0].cells[idx].text = str(header)
    for row in rows:
        cells = table.add_row().cells
        for idx, value in enumerate(row[: len(headers)]):
            cells[idx].text = "" if value is None else str(value)
    for row_idx, row in enumerate(table.rows):
        for col_idx, cell in enumerate(row.cells):
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
            set_cell_margins(cell)
            if widths and col_idx < len(widths):
                cell.width = Inches(widths[col_idx])
            if row_idx == 0:
                set_cell_shading(cell, "F2F4F7")
            for p in cell.paragraphs:
                p.paragraph_format.space_after = Pt(0)
                for run in p.runs:
                    set_run_font(run, size=9, bold=(row_idx == 0))
    return table


def add_cover(doc: Document, config: dict[str, Any]):
    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title.paragraph_format.space_before = Pt(120)
    run = title.add_run(config["report_title"])
    set_run_font(run, size=24, bold=True, color="0B2545")

    subtitle = doc.add_paragraph(f"{config['department']}\n{config['complete_date']}")
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for run in subtitle.runs:
        set_run_font(run, size=13)
    doc.add_page_break()


def add_overview(doc: Document, config: dict[str, Any]):
    doc.add_heading("概览", level=1)
    rows = [
        ["文档名称", config["report_title"]],
        ["负责人", config.get("owner", "")],
        ["审核人", config.get("reviewer", "")],
        ["完成时间", config.get("complete_date", "")],
        ["事件名称", config.get("event_name", "")],
        ["事件时间", config.get("event_time", "")],
        ["事件类型", config.get("event_type", "")],
        ["事件来源", config.get("event_source", "")],
        ["先验场景", config.get("prior_scenario", "")],
        ["后验场景", config.get("posterior_scenario", "")],
        ["结论等级", config.get("confidence", "")],
    ]
    add_table(doc, ["项目", "内容"], rows, widths=[1.55, 4.95])


def add_summary(doc: Document, config: dict[str, Any], inferred_iocs: list[dict[str, str]]):
    doc.add_heading("一、概述", level=1)
    summary = config.get("summary") or (
        f"本报告围绕“{config['event_name']}”开展溯源分析。当前材料包含 "
        f"{len(inferred_iocs)} 个自动识别 IOC，并结合告警、通联、路径和受害侧统计进行研判。"
        "后续应根据资产归属、样本分析和日志回溯继续补充证据。"
    )
    doc.add_paragraph(summary)
    if config.get("threat_background"):
        doc.add_paragraph(config["threat_background"])

    findings = config.get("key_findings") or [
        "已形成初始 IOC、通联路径、受害侧访问统计和证据截图的基础证据链。",
        "归因判断应结合本地日志事实与公开威胁情报，区分已证实事实、合理推断和待核验事项。",
    ]
    doc.add_heading("关键发现", level=2)
    for item in findings:
        add_bullet(doc, item)


def add_analysis_sections(
    doc: Document,
    config: dict[str, Any],
    root: Path,
    path_edges: list[tuple[str, str, str, str]],
    victim_counts: list[tuple[str, str]],
):
    doc.add_heading("二、溯源详细过程", level=1)
    doc.add_paragraph(config["methodology"])

    for idx, section in enumerate(config.get("analysis_sections", []), start=1):
        doc.add_heading(f"（{to_chinese_number(idx)}）{section.get('title', f'第{idx}阶段分析')}", level=2)
        doc.add_heading("1.阶段目标", level=3)
        doc.add_paragraph(section.get("objective", "补充本阶段分析目标。"))

        doc.add_heading("2.分析过程", level=3)
        for text in section.get("process") or ["结合本阶段证据材料开展交叉分析，确认线索的可用性、关联关系和扩展方向。"]:
            doc.add_paragraph(text)

        images = []
        for image in section.get("images", []):
            if isinstance(image, str):
                image = {"path": image}
            found = find_first(root, image.get("path") or image.get("keyword"), ".png")
            if found:
                images.append((found, image.get("caption") or found.stem, float(image.get("width", 6.3))))
        for found in find_images(root, config, section.get("image_keywords", [])):
            if all(found != existing[0] for existing in images):
                images.append((found, found.stem, 6.3))
        for path, caption, width in images[:3]:
            add_picture(doc, path, caption, width)

        if idx == 2 and path_edges:
            add_table(
                doc,
                ["时间", "源节点", "目标节点", "关系说明"],
                [[t, s, d, desc] for t, s, d, desc in path_edges],
                widths=[1.35, 1.45, 1.45, 2.25],
            )
        if idx == 3 and victim_counts:
            add_table(
                doc,
                ["受害/访问源 IP", "请求次数"],
                [[ip, count] for ip, count in victim_counts],
                widths=[3.4, 1.4],
            )

        doc.add_heading("3.特征总结", level=3)
        for text in section.get("summary") or ["本阶段证据可支撑后续扩展分析，但仍需结合资产与日志上下文继续核验。"]:
            add_bullet(doc, text)


def add_conclusion(doc: Document, config: dict[str, Any]):
    doc.add_heading("三、溯源分析结论", level=1)
    conclusion = config.get("conclusion") or (
        f"综合现有 IOC、通联路径、告警与受害侧统计，本次事件可判定为与"
        f"“{config['attribution_subject']}”相关的安全事件，当前置信度为{config['confidence']}。"
        "由于缺少样本哈希、载荷代码相似性、攻击者操作细节等强证据，结论中应保留证据限制说明。"
    )
    doc.add_paragraph(conclusion)

    doc.add_heading("处置建议", level=2)
    for item in config.get("recommendations", []):
        add_number(doc, item)


def add_appendices(
    doc: Document,
    config: dict[str, Any],
    iocs: list[dict[str, str]],
    victim_counts: list[tuple[str, str]],
):
    doc.add_heading("附件一 IOC 信息", level=1)
    add_table(
        doc,
        ["序号", "IOC", "类型", "角色/说明", "证据来源"],
        [[idx, item["value"], item["type"], item["role"], item["source"]] for idx, item in enumerate(iocs, start=1)],
        widths=[0.45, 1.55, 0.7, 2.2, 1.6],
    )

    attackers = config.get("attackers") or [item["value"] for item in iocs if item.get("role") in {"攻击者", "攻击基础设施"}]
    if not attackers:
        attackers = [item["value"] for item in iocs]
    doc.add_heading("附件二 攻击者数量与列表", level=1)
    doc.add_paragraph(f"共涉及 {len(attackers)} 个攻击者/关联攻击基础设施线索，具体如下。")
    add_table(doc, ["序号", "攻击者 IP 地址或域名"], [[idx, value] for idx, value in enumerate(attackers, start=1)], widths=[0.6, 3.2])

    victims = config.get("victims") or [ip for ip, _ in victim_counts]
    doc.add_heading("附件三 受害者数量与列表", level=1)
    doc.add_paragraph(f"共涉及 {len(victims)} 个受害/访问源线索，具体如下。")
    if victim_counts:
        add_table(
            doc,
            ["序号", "受害 IP 地址", "请求次数"],
            [[idx, ip, count] for idx, (ip, count) in enumerate(victim_counts, start=1)],
            widths=[0.55, 3.2, 1.2],
        )
    else:
        add_table(doc, ["序号", "受害 IP 地址或域名"], [[idx, value] for idx, value in enumerate(victims, start=1)], widths=[0.6, 3.2])

    if config.get("references"):
        doc.add_heading("附件四 参考情报来源", level=1)
        for item in config["references"]:
            add_bullet(doc, item)


def to_chinese_number(value: int) -> str:
    numbers = "零一二三四五六七八九十"
    if 1 <= value <= 10:
        return numbers[value]
    return str(value)


def build_report(paths: ReportPaths, config: dict[str, Any]) -> Path:
    path_graph = find_path_graph(paths.root, config)
    ioc_text = find_ioc_text(paths.root, config)
    victim_csv = find_victim_csv(paths.root, config)

    path_edges = read_path_edges(path_graph)
    victim_counts = read_victim_counts(victim_csv)
    inferred_iocs = read_iocs_from_text(ioc_text)
    iocs = normalize_iocs(config, inferred_iocs)

    doc = Document()
    configure_document(doc)
    add_cover(doc, config)
    add_overview(doc, config)
    add_summary(doc, config, inferred_iocs)
    add_analysis_sections(doc, config, paths.root, path_edges, victim_counts)
    add_conclusion(doc, config)
    add_appendices(doc, config, iocs, victim_counts)
    doc.save(paths.output)
    return paths.output


def init_config(path: Path):
    path.write_text(json.dumps(SAMPLE_CONFIG, ensure_ascii=False, indent=2), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Generate a reusable source-attribution DOCX report.")
    parser.add_argument("--root", default=".", help="Event artifact directory. Defaults to current directory.")
    parser.add_argument("--config", help="JSON config file. Optional; missing fields use defaults.")
    parser.add_argument("--output", help="Output DOCX path. Defaults to '<report_title>.docx' under root.")
    parser.add_argument("--init-config", help="Write an example config JSON and exit.")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    if args.init_config:
        init_config(Path(args.init_config))
        print(Path(args.init_config).resolve())
        return

    config = load_config(Path(args.config).resolve() if args.config else None)
    output = resolve_output(root, config, args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    result = build_report(ReportPaths(root=root, output=output), config)
    print(result)


if __name__ == "__main__":
    main()
