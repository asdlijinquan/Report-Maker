"""
Reusable source-attribution report generator aligned with the official
v1.2 template (`report-skills/assets/溯源分析报告模板v1.2-简版.docx`).

Usage:
  python normal_attribution_report.py --root <event_dir> --config report_config.json
  python normal_attribution_report.py --root <event_dir> --config report_config.json --template <template.docx>
  python normal_attribution_report.py --init-config report_config.example.json

The config file and template path are optional. When omitted, the script:
  - Auto-discovers `溯源分析报告模板v1.2-简版.docx` to preserve official China Mobile
    header logo, footer page numbers, A4 layout, styles, TOC, and overview table format.
  - Infers common artifacts from the event directory, including:
      * attack path diagram PNG, usually named like "*攻击路径*.png"
      * path graph JSON, usually named like "*路径*.json"
      * IOC text, usually named like "*域名*.txt" / "*ioc*.txt" / "*线索*.txt"
      * victim/request-count CSV, usually named like "_SELECT_*.csv"
      * PNG evidence screenshots
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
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
from docx.shared import Cm, Inches, Pt, RGBColor


TEMPLATE_FILENAME = "溯源分析报告模板v1.2-简版.docx"

# Exact line spacing in official template: 578 twips = 28.9 pt
BODY_LINE_SPACING_TWIPS = 578
BODY_FIRST_LINE_CHARS = 200
BODY_FIRST_LINE_TWIPS = 640

DEFAULT_CONFIG: dict[str, Any] = {
    "event_name": "XXX事件",
    "report_title": "",
    "body_title": "",
    "cover_subtitle": "溯源分析报告",
    "cover_date": "",
    "department": "网络事业部",
    "header_text": "",
    "owner": "",
    "reviewer": "",
    "complete_date": "",
    "event_time": "",
    "event_type": "网络攻击事件",
    "event_source": "平台告警、通联日志、威胁情报与人工分析",
    "prior_scenario": "待补充",
    "posterior_scenario": "待补充",
    "attacker_count": "",
    "victim_count": "",
    "confidence": "",
    "attribution_subject": "待研判攻击组织/攻击者",
    "summary": "",
    "threat_background": "",
    "key_findings": [],
    "methodology": (
        "通过对告警日志、DNS解析、NetFlow通联及威胁情报数据分析，以初始线索为入口开展多轮扩展研判。"
        "总体溯源思路如下：先核验初始IOC的活跃状态与情报属性，再围绕核心节点开展多轮上下跳扩展与告警验证，"
        "最终形成攻击路径与溯源分析结论。"
    ),
    "attack_path_description": "",
    "conclusion": "",
    "recommendations": [],
    "references": [],
    "ioc": [],
    "attackers": [],
    "victims": [],
    "detailed_tables": False,
    "artifacts": {
        "attack_path_image": "",
        "path_graph_json": "",
        "ioc_text": "",
        "victim_count_csv": "",
        "evidence_images": [],
    },
    "analysis_sections": [
        {
            "title": "第一阶段——初始线索分析",
            "objective": "确认初始线索（域名、IP、哈希等）的情报属性及在平台侧的解析、通联或告警痕迹，确定可扩展的分析入口。",
            "intel_analysis": [],
            "log_analysis": [],
            "process": [],
            "summary": [],
            "intel_images": [],
            "log_images": [],
            "intel_image_keywords": ["情报", "threatbook", "微步"],
            "log_image_keywords": ["线索", "domain", "域名", "dns"],
            "image_keywords": ["线索", "domain", "域名"],
        },
        {
            "title": "第二阶段——第一轮扩展线索分析",
            "objective": "围绕第一阶段确认的核心节点检索通联、上一跳、下一跳与关联情报，扩展攻击者基础设施、跳板和中转节点。",
            "intel_analysis": [],
            "log_analysis": [],
            "process": [],
            "summary": [],
            "intel_images": [],
            "log_images": [],
            "intel_image_keywords": ["一轮情报", "扩展情报", "ip信誉"],
            "log_image_keywords": ["netflow", "通联", "路径", "attack"],
            "image_keywords": ["netflow", "路径", "attack"],
        },
        {
            "title": "第三阶段——第二轮扩展线索分析",
            "objective": "对扩展节点开展威胁情报复核与告警、受害侧访问日志交叉验证，梳理受影响资产范围并沉淀攻击特征。",
            "intel_analysis": [],
            "log_analysis": [],
            "process": [],
            "summary": [],
            "intel_images": [],
            "log_images": [],
            "intel_image_keywords": ["二轮情报", "关联情报", "画像"],
            "log_image_keywords": ["告警", "受害", "victim", "三轮"],
            "image_keywords": ["告警", "受害", "victim"],
        },
    ],
}


SAMPLE_CONFIG: dict[str, Any] = {
    "event_name": "2026年5月APT-C-09（摩诃草）攻击事件",
    "report_title": "2026年5月APT-C-09（摩诃草）攻击事件溯源分析报告",
    "department": "网络事业部",
    "owner": "XXX",
    "reviewer": "YYY",
    "complete_date": "2026/6/5",
    "cover_date": "2026年6月",
    "event_time": "2026/5/18",
    "event_type": "APT攻击",
    "event_source": "外部威胁情报、平台告警、NetFlow、DNS解析与通联关系分析",
    "prior_scenario": "仿冒域名、疑似C2通信",
    "posterior_scenario": "APT相关攻击基础设施活动",
    "confidence": "中高置信度",
    "attribution_subject": "APT-C-09（摩诃草）",
    "summary": (
        "2026年6月1日，中国移动网络攻击溯源平台运营团队发现相关IOC存在异常通联情况。"
        "经排查分析，本次事件为疑似APT-C-09（摩诃草）定向攻击活动。"
        "经溯源分析，扩展发现关联C2基础设施、中转节点及受影响访问源。详情如下："
    ),
    "methodology": (
        "通过对DNS解析、NetFlow通联、告警日志及威胁情报数据分析，围绕初始线索开展多轮扩展溯源。"
        "总体溯源思路如下：第一阶段核验初始IOC情报属性及本地解析通联事实；"
        "第二阶段追踪核心节点上下跳关系扩展基础设施；"
        "第三阶段利用告警日志与受害侧统计验证节点威胁属性并梳理影响范围。"
    ),
    "attack_path_description": "境外C2控制节点 → 境内中转/跳板节点 → 境内受害访问源。",
    "analysis_sections": [
        {
            "title": "第一阶段——初始线索分析",
            "objective": "确认初始线索的情报属性及本地DNS、通联与告警活动情况，确定可扩展入口。",
            "intel_analysis": [
                "通过微步在线威胁情报平台查询初始IOC信誉、标签及历史解析记录，核实恶意属性与关联团伙标签。"
            ],
            "log_analysis": [
                "核查DNS解析日志与NetFlow通联记录，确认初始域名与IP在事件窗口内存在真实解析和通信活动。"
            ],
            "summary": [
                "初始线索同时包含域名与IP，具备通过情报与多源日志交叉印证的条件。"
            ],
            "intel_image_keywords": ["情报", "threatbook", "微步"],
            "log_image_keywords": ["线索", "domain", "域名", "dns"],
        },
        {
            "title": "第二阶段——第一轮扩展线索分析",
            "objective": "围绕第一阶段确认的核心节点追查上下跳关系，扩展攻击者基础设施与中转节点。",
            "intel_analysis": [
                "对第一轮扩展出的境外及境内关联IP开展信誉、ASN、开放端口及关联域名分析。"
            ],
            "log_analysis": [
                "检索NetFlow通联与攻击路径关系，识别出连接多个境外节点的关键汇聚/中转节点。"
            ],
            "summary": [
                "攻击链路呈现“境外控制节点 → 境内中转汇聚节点”的多层跳板特征。"
            ],
            "intel_image_keywords": ["一轮情报", "扩展情报"],
            "log_image_keywords": ["netflow", "路径", "attack"],
        },
        {
            "title": "第三阶段——第二轮扩展线索分析",
            "objective": "结合告警日志与受害侧访问统计验证扩展节点威胁属性，梳理受影响资产范围。",
            "intel_analysis": [
                "综合多源公开威胁情报与组织TTPs，比对本次事件基础设施特征与历史活动模式。"
            ],
            "log_analysis": [
                "关联平台告警日志与受害侧请求次数统计，确认高危告警集中节点及高频访问受害源IP。"
            ],
            "summary": [
                "告警、路径与访问频次三类证据相互印证，头部受害访问源具备明显集中特征，建议优先核查。"
            ],
            "intel_image_keywords": ["二轮情报", "画像"],
            "log_image_keywords": ["告警", "受害", "victim", "三轮"],
        },
    ],
    "conclusion": (
        "综合威胁情报、初始IOC、DNS解析、NetFlow通联及告警日志，本次事件判定为与APT-C-09（摩诃草）"
        "相关的攻击基础设施活动，归因置信度为中高。受限于当前未获取恶意载荷样本及主机侧取证日志，"
        "上述结论以基础设施与通联特征关联为主，后续需结合终端排查与样本分析进一步核验。"
    ),
    "recommendations": [
        "对附件所列高危恶意IP与域名实施封禁、监测与历史日志回溯。",
        "优先排查关键中转节点及高频请求受害源主机，核验异常进程、计划任务及外联记录。",
        "固化查询条件、原始日志与平台截图证据，持续跟踪关联基础设施动态。",
    ],
    "references": [],
}


@dataclass
class ReportPaths:
    root: Path
    output: Path
    template: Path | None = None


def deep_merge(base: dict[str, Any], update: dict[str, Any]) -> dict[str, Any]:
    merged = deepcopy(base)
    for key, value in update.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def normalize_paragraphs(value: Any) -> list[str]:
    if not value:
        return []
    if isinstance(value, str):
        return [line.strip() for line in value.splitlines() if line.strip()]
    if isinstance(value, list):
        items: list[str] = []
        for entry in value:
            if entry is None:
                continue
            text = str(entry).strip()
            if text:
                items.append(text)
        return items
    text = str(value).strip()
    return [text] if text else []


def derive_cover_date(complete_date: str) -> str:
    match = re.search(r"(\d{4})\D+(\d{1,2})", complete_date or "")
    if match:
        return f"{match.group(1)}年{int(match.group(2))}月"
    today = date.today()
    return f"{today.year}年{today.month}月"


def derive_body_title(config: dict[str, Any]) -> str:
    if config.get("body_title"):
        return str(config["body_title"])
    event_name = str(config.get("event_name") or "").strip()
    if not event_name:
        return str(config.get("report_title") or "安全事件攻击溯源报告")
    if event_name.endswith("攻击事件"):
        return f"{event_name}溯源分析报告"
    if event_name.endswith("事件"):
        return f"{event_name}攻击溯源报告"
    return str(config.get("report_title") or f"{event_name}攻击溯源报告")


def derive_header_text(config: dict[str, Any]) -> str:
    if config.get("header_text"):
        return str(config["header_text"])
    dept = str(config.get("department") or "网络事业部").strip()
    event_name = str(config.get("event_name") or "安全事件").strip()
    return f"中国移动{dept}{event_name}溯源报告"


def find_default_template(root: Path, explicit: str | None = None) -> Path | None:
    if explicit:
        path = Path(explicit)
        if not path.is_absolute():
            for base in (Path.cwd(), root, Path(__file__).resolve().parent):
                candidate = base / path
                if candidate.exists():
                    return candidate.resolve()
        return path.resolve() if path.exists() else None

    script_dir = Path(__file__).resolve().parent
    candidates = [
        script_dir.parent / "report-skills" / "assets" / TEMPLATE_FILENAME,
        script_dir / "assets" / TEMPLATE_FILENAME,
        script_dir / TEMPLATE_FILENAME,
        root / TEMPLATE_FILENAME,
        root / "report-skills" / "assets" / TEMPLATE_FILENAME,
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate.resolve()
    return None


def load_config(path: Path | None) -> dict[str, Any]:
    config = deepcopy(DEFAULT_CONFIG)
    if path:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        config = deep_merge(config, loaded)
    if not config["complete_date"]:
        config["complete_date"] = date.today().strftime("%Y/%m/%d")
    if not config["cover_date"]:
        config["cover_date"] = derive_cover_date(config["complete_date"])
    if not config["report_title"]:
        config["report_title"] = f"{config['event_name']}溯源分析报告"
    if not config["body_title"]:
        config["body_title"] = derive_body_title(config)
    if not config["header_text"]:
        config["header_text"] = derive_header_text(config)
    return config


def resolve_output(root: Path, config: dict[str, Any], output: str | None) -> Path:
    if output:
        out = Path(output)
        if out.is_absolute():
            return out
        if out.parent != Path("."):
            return out.resolve()
        return root / out
    safe_name = config["report_title"].replace("/", "-").replace("\\", "-")
    return root / f"{safe_name}.docx"


def find_first(root: Path, candidates: list[str] | str | None, suffix: str | None = None) -> Path | None:
    if not candidates:
        return None
    if isinstance(candidates, str):
        candidates = [candidates]
    for item in candidates:
        if not item:
            continue
        p = Path(item)
        if not p.is_absolute():
            p = root / p
        if p.exists() and p.is_file():
            return p
    if not root.exists():
        return None
    for item in candidates:
        if not item:
            continue
        for path in sorted(root.iterdir()):
            if path.is_file() and item.lower() in path.name.lower() and (suffix is None or path.suffix.lower() == suffix):
                return path
    return None


def find_attack_path_image(root: Path, config: dict[str, Any]) -> Path | None:
    configured = config["artifacts"].get("attack_path_image")
    for ext in (".png", ".jpg", ".jpeg"):
        found = find_first(root, configured, ext) if configured else None
        if found:
            return found
    for ext in (".png", ".jpg", ".jpeg"):
        found = find_first(root, ["攻击路径", "attack_path", "attackpath", "路径图"], ext)
        if found:
            return found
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


def find_images(
    root: Path,
    configured_items: list[Any] | None = None,
    keywords: list[str] | None = None,
    exclude: set[Path] | None = None,
) -> list[tuple[Path, str, float]]:
    exclude = exclude or set()
    images: list[tuple[Path, str, float]] = []
    seen: set[Path] = set()

    for item in configured_items or []:
        if isinstance(item, str):
            item = {"path": item}
        if not isinstance(item, dict):
            continue
        target = item.get("path") or item.get("keyword")
        found = None
        for ext in (".png", ".jpg", ".jpeg", None):
            found = find_first(root, target, ext)
            if found:
                break
        if found:
            resolved = found.resolve()
            if resolved not in exclude and resolved not in seen:
                images.append((resolved, item.get("caption") or found.stem, float(item.get("width", 5.8))))
                seen.add(resolved)

    if keywords and root.exists():
        for ext in ("*.png", "*.jpg", "*.jpeg"):
            for path in sorted(root.glob(ext)):
                resolved = path.resolve()
                if resolved in exclude or resolved in seen:
                    continue
                if any(k.lower() in path.name.lower() for k in keywords if k):
                    images.append((resolved, path.stem, 5.8))
                    seen.add(resolved)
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
                "role": item.get("role") or "",
                "source": item.get("source") or item.get("evidence") or "",
            }
        )
        seen.add(value)
    return rows


def format_ioc_display(item: dict[str, str]) -> str:
    value = item["value"]
    meta_parts: list[str] = []
    if item.get("type"):
        meta_parts.append(item["type"])
    role = (item.get("role") or "").strip()
    if role and role != "待研判":
        meta_parts.append(role)
    source = (item.get("source") or "").strip()
    if source and source != "配置/自动识别":
        meta_parts.append(f"来源：{source}")
    if len(meta_parts) <= 1 and not role and not source:
        return value
    return f"{value}（{'，'.join(meta_parts)}）"


def resolve_attackers(config: dict[str, Any], iocs: list[dict[str, str]]) -> list[str]:
    configured = config.get("attackers") or []
    if configured:
        return [str(x).strip() for x in configured if str(x).strip()]
    tagged = [
        item["value"]
        for item in iocs
        if any(k in (item.get("role") or "") for k in ("攻击", "C2", "c2", "控制", "钓鱼", "跳板", "恶意"))
    ]
    if tagged:
        return tagged
    return [item["value"] for item in iocs]


def resolve_victims(config: dict[str, Any], victim_counts: list[tuple[str, str]]) -> list[str]:
    configured = config.get("victims") or []
    if configured:
        return [str(x).strip() for x in configured if str(x).strip()]
    return [ip for ip, _ in victim_counts]


# ---------------------------------------------------------------------------
# Low-level XML & formatting helpers aligned with v1.2 official template
# ---------------------------------------------------------------------------

def set_run_font(
    run,
    east_asia: str = "仿宋",
    ascii_font: str = "Times New Roman",
    size: int | float | None = 16,
    bold: bool | None = None,
    color: str | None = None,
):
    run.font.name = ascii_font
    rPr = run._element.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.insert(0, rFonts)
    rFonts.set(qn("w:ascii"), ascii_font)
    rFonts.set(qn("w:hAnsi"), ascii_font)
    rFonts.set(qn("w:eastAsia"), east_asia)
    rFonts.set(qn("w:cs"), ascii_font)
    if size is not None:
        run.font.size = Pt(size)
    if bold is not None:
        run.bold = bold
    if color:
        run.font.color.rgb = RGBColor.from_string(color)


def set_paragraph_indent(p, first_line_chars: int = BODY_FIRST_LINE_CHARS, first_line_twips: int = BODY_FIRST_LINE_TWIPS):
    pPr = p._p.get_or_add_pPr()
    ind = pPr.find(qn("w:ind"))
    if ind is None:
        ind = OxmlElement("w:ind")
        pPr.append(ind)
    ind.set(qn("w:firstLineChars"), str(first_line_chars))
    ind.set(qn("w:firstLine"), str(first_line_twips))


def set_paragraph_spacing(
    p,
    line: int | None = BODY_LINE_SPACING_TWIPS,
    line_rule: str = "exact",
    before: int | None = None,
    after: int | None = None,
):
    elm = p._p if hasattr(p, "_p") else p._element
    pPr = elm.get_or_add_pPr()
    spacing = pPr.find(qn("w:spacing"))
    if spacing is None:
        spacing = OxmlElement("w:spacing")
        pPr.append(spacing)
    if line is not None:
        spacing.set(qn("w:line"), str(line))
        spacing.set(qn("w:lineRule"), line_rule)
    if before is not None:
        spacing.set(qn("w:before"), str(before))
    if after is not None:
        spacing.set(qn("w:after"), str(after))


def set_cell_borders(cell, **edges: tuple[str, int, str]):
    tcPr = cell._tc.get_or_add_tcPr()
    tcBorders = tcPr.find(qn("w:tcBorders"))
    if tcBorders is None:
        tcBorders = OxmlElement("w:tcBorders")
        tcPr.append(tcBorders)
    for edge, (val, sz, color) in edges.items():
        node = tcBorders.find(qn(f"w:{edge}"))
        if node is None:
            node = OxmlElement(f"w:{edge}")
            tcBorders.append(node)
        node.set(qn("w:val"), val)
        node.set(qn("w:sz"), str(sz))
        node.set(qn("w:space"), "0")
        node.set(qn("w:color"), color)


def set_cell_width_dxa(cell, width_dxa: int):
    tcPr = cell._tc.get_or_add_tcPr()
    tcW = tcPr.find(qn("w:tcW"))
    if tcW is None:
        tcW = OxmlElement("w:tcW")
        tcPr.append(tcW)
    tcW.set(qn("w:w"), str(width_dxa))
    tcW.set(qn("w:type"), "dxa")


def set_row_height_dxa(row, height_dxa: int, rule: str = "atLeast"):
    trPr = row._tr.get_or_add_trPr()
    trHeight = trPr.find(qn("w:trHeight"))
    if trHeight is None:
        trHeight = OxmlElement("w:trHeight")
        trPr.append(trHeight)
    trHeight.set(qn("w:val"), str(height_dxa))
    if rule:
        trHeight.set(qn("w:hRule"), rule)


def set_table_width_dxa(table, width_dxa: int | None = None, col_widths_dxa: list[int] | None = None):
    tblPr = table._tbl.tblPr
    if width_dxa is not None:
        tblW = tblPr.find(qn("w:tblW"))
        if tblW is None:
            tblW = OxmlElement("w:tblW")
            tblPr.append(tblW)
        tblW.set(qn("w:w"), str(width_dxa))
        tblW.set(qn("w:type"), "dxa")
    if col_widths_dxa:
        tblGrid = table._tbl.tblGrid
        if tblGrid is not None:
            for child in list(tblGrid):
                tblGrid.remove(child)
            for w in col_widths_dxa:
                gridCol = OxmlElement("w:gridCol")
                gridCol.set(qn("w:w"), str(w))
                tblGrid.append(gridCol)


def set_cell_shading(cell, fill: str):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = tc_pr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        tc_pr.append(shd)
    shd.set(qn("w:fill"), fill)


def set_cell_margins(cell, top=60, start=108, bottom=60, end=108):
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


def enable_update_fields_on_open(doc: Document):
    settings = doc.settings.element
    if settings.find(qn("w:updateFields")) is None:
        node = OxmlElement("w:updateFields")
        node.set(qn("w:val"), "true")
        settings.append(node)


def update_template_header(doc: Document, header_text: str):
    """Replace placeholder text in the template header while preserving the logo drawing."""
    for section in doc.sections:
        header = section.header
        replaced = False
        for p in header.paragraphs:
            text_runs = [r for r in p.runs if r._r.find(f".//{qn('w:drawing')}") is None]
            if text_runs:
                text_runs[0].text = header_text
                for extra in text_runs[1:]:
                    extra.text = ""
                replaced = True
                break
        if not replaced and header.paragraphs:
            p = header.paragraphs[0]
            run = p.add_run(header_text)
            set_run_font(run, east_asia="仿宋", ascii_font="仿宋", size=10.5)


def clear_document_body(doc: Document):
    """Remove all body elements except trailing sectPr, preserving template headers/footers/styles."""
    body = doc.element.body
    for child in list(body):
        if child.tag != qn("w:sectPr"):
            body.remove(child)


def add_page_number_footer(section):
    """Fallback footer matching template (`第 X 页`) when no template file is available."""
    footer = section.footer
    p = footer.paragraphs[0] if footer.paragraphs else footer.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r1 = p.add_run("第 ")
    set_run_font(r1, east_asia="仿宋", ascii_font="仿宋", size=10)

    for fld_type, instr in (("begin", None), (None, "PAGE   \\* MERGEFORMAT"), ("separate", None), ("end", None)):
        r = p.add_run()
        set_run_font(r, east_asia="仿宋", ascii_font="仿宋", size=10)
        if fld_type:
            fld = OxmlElement("w:fldChar")
            fld.set(qn("w:fldCharType"), fld_type)
            r._r.append(fld)
        else:
            it = OxmlElement("w:instrText")
            it.set(qn("xml:space"), "preserve")
            it.text = instr
            r._r.append(it)

    r2 = p.add_run(" 页")
    set_run_font(r2, east_asia="仿宋", ascii_font="仿宋", size=10)


def configure_fallback_document(doc: Document, config: dict[str, Any]):
    """Configure A4 page layout and official v1.2 Chinese styles when building without a template."""
    section = doc.sections[0]
    section.page_width = Cm(21.0)
    section.page_height = Cm(29.7)
    section.top_margin = Cm(2.54)
    section.bottom_margin = Cm(2.54)
    section.left_margin = Cm(3.17)
    section.right_margin = Cm(3.17)
    section.header_distance = Cm(1.5)
    section.footer_distance = Cm(1.75)

    # Header with bottom border
    hp = section.header.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.LEFT
    pPr = hp._p.get_or_add_pPr()
    pBdr = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), "4")
    bottom.set(qn("w:space"), "1")
    bottom.set(qn("w:color"), "auto")
    pBdr.append(bottom)
    pPr.append(pBdr)
    hrun = hp.add_run(config["header_text"])
    set_run_font(hrun, east_asia="仿宋", ascii_font="仿宋", size=10.5)

    add_page_number_footer(section)

    normal = doc.styles["Normal"]
    normal.font.name = "Times New Roman"
    normal._element.get_or_add_rPr().get_or_add_rFonts().set(qn("w:eastAsia"), "仿宋")
    normal.font.size = Pt(16)

    for style_name, ea_font, ascii_font, bold in [
        ("Heading 1", "黑体", "Times New Roman", False),
        ("Heading 2", "楷体", "Times New Roman", True),
        ("Heading 3", "仿宋", "仿宋", True),
        ("Heading 4", "仿宋", "仿宋", True),
    ]:
        st = doc.styles[style_name]
        st.font.name = ascii_font
        rPr = st._element.get_or_add_rPr()
        rFonts = rPr.find(qn("w:rFonts"))
        if rFonts is None:
            rFonts = OxmlElement("w:rFonts")
            rPr.insert(0, rFonts)
        rFonts.set(qn("w:ascii"), ascii_font)
        rFonts.set(qn("w:hAnsi"), ascii_font)
        rFonts.set(qn("w:eastAsia"), ea_font)
        st.font.size = Pt(16)
        st.font.bold = bold
        st.font.color.rgb = RGBColor(0, 0, 0)
        set_paragraph_spacing(st, line=BODY_LINE_SPACING_TWIPS, line_rule="exact")


def create_base_document(template_path: Path | None, config: dict[str, Any]) -> Document:
    if template_path and template_path.exists():
        doc = Document(str(template_path))
        update_template_header(doc, config["header_text"])
        clear_document_body(doc)
    else:
        doc = Document()
        configure_fallback_document(doc, config)
    enable_update_fields_on_open(doc)
    return doc


# ---------------------------------------------------------------------------
# High-level content builders (v1.2 template structure)
# ---------------------------------------------------------------------------

def add_blank_lines(doc: Document, count: int = 1, line_twips: int = 360):
    for _ in range(count):
        p = doc.add_paragraph()
        set_paragraph_spacing(p, line=line_twips, line_rule="auto")


def add_v12_heading(doc: Document, text: str, level: int):
    p = doc.add_paragraph(style=f"Heading {level}")
    set_paragraph_indent(p, first_line_chars=BODY_FIRST_LINE_CHARS, first_line_twips=BODY_FIRST_LINE_TWIPS)
    set_paragraph_spacing(p, line=BODY_LINE_SPACING_TWIPS, line_rule="exact")
    p.add_run(str(text))
    return p


def add_body_paragraph(doc: Document, text: str, indent: bool = True, bold: bool = False):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    set_paragraph_spacing(p, line=BODY_LINE_SPACING_TWIPS, line_rule="exact")
    if indent:
        set_paragraph_indent(p, first_line_chars=BODY_FIRST_LINE_CHARS, first_line_twips=BODY_FIRST_LINE_TWIPS)
    run = p.add_run(str(text))
    set_run_font(run, east_asia="仿宋", ascii_font="Times New Roman", size=16, bold=bold)
    return p


def add_caption(doc: Document, text: str):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_paragraph_spacing(p, line=300, line_rule="auto", before=60, after=120)
    run = p.add_run(str(text))
    set_run_font(run, east_asia="仿宋", ascii_font="Times New Roman", size=10.5, color="595959")
    return p


def add_picture(doc: Document, path: Path, caption: str = "", width: float = 5.6):
    if not path or not path.exists():
        return
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_paragraph_spacing(p, line=240, line_rule="auto", before=80, after=40)
    run = p.add_run()
    run.add_picture(str(path), width=Inches(min(width, 5.7)))
    if caption:
        add_caption(doc, caption)


def add_cover(doc: Document, config: dict[str, Any]):
    add_blank_lines(doc, 4)

    p_event = doc.add_paragraph()
    p_event.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_paragraph_spacing(p_event, line=360, line_rule="auto")
    r_event = p_event.add_run(config["event_name"])
    set_run_font(r_event, east_asia="黑体", ascii_font="黑体", size=36, bold=False)

    p_sub = doc.add_paragraph()
    p_sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_paragraph_spacing(p_sub, line=360, line_rule="auto")
    r_sub = p_sub.add_run(config.get("cover_subtitle") or "溯源分析报告")
    set_run_font(r_sub, east_asia="黑体", ascii_font="黑体", size=36, bold=False)

    add_blank_lines(doc, 5)

    p_date = doc.add_paragraph()
    p_date.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_paragraph_spacing(p_date, line=360, line_rule="auto")
    r_date = p_date.add_run(config["cover_date"])
    set_run_font(r_date, east_asia="黑体", ascii_font="黑体", size=18, bold=True)

    p_dept = doc.add_paragraph()
    p_dept.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_paragraph_spacing(p_dept, line=360, line_rule="auto")
    r_dept = p_dept.add_run(config["department"])
    set_run_font(r_dept, east_asia="黑体", ascii_font="黑体", size=18, bold=True)

    doc.add_page_break()


def _toc_style_name(doc: Document, level: int) -> str | None:
    for candidate in (f"toc {level}", f"TOC {level}"):
        try:
            _ = doc.styles[candidate]
            return candidate
        except KeyError:
            continue
    return None


def add_toc_page(doc: Document, toc_entries: list[tuple[int, str]]):
    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_paragraph_spacing(p_title, line=360, line_rule="auto")
    r_title = p_title.add_run("目  录")
    set_run_font(r_title, east_asia="黑体", ascii_font="黑体", size=18, bold=True)

    add_blank_lines(doc, 1)

    # Native Word TOC field (levels 1-3) with pre-populated entries and dirty=true
    # so Word refreshes exact page numbers automatically upon opening.
    entries = toc_entries or [(1, "一、概述")]
    for idx, (level, title) in enumerate(entries):
        style_name = _toc_style_name(doc, level)
        p = doc.add_paragraph(style=style_name) if style_name else doc.add_paragraph()
        pPr = p._p.get_or_add_pPr()
        tabs = OxmlElement("w:tabs")
        tab = OxmlElement("w:tab")
        tab.set(qn("w:val"), "right")
        tab.set(qn("w:leader"), "dot")
        tab.set(qn("w:pos"), "8296")
        tabs.append(tab)
        pPr.append(tabs)

        if idx == 0:
            r_begin = p.add_run()
            fld_begin = OxmlElement("w:fldChar")
            fld_begin.set(qn("w:fldCharType"), "begin")
            fld_begin.set(qn("w:dirty"), "true")
            r_begin._r.append(fld_begin)

            r_instr = p.add_run()
            instr = OxmlElement("w:instrText")
            instr.set(qn("xml:space"), "preserve")
            instr.text = ' TOC \\o "1-3" \\h \\z \\u '
            r_instr._r.append(instr)

            r_sep = p.add_run()
            fld_sep = OxmlElement("w:fldChar")
            fld_sep.set(qn("w:fldCharType"), "separate")
            r_sep._r.append(fld_sep)

        r_text = p.add_run(title)
        toc_font = "黑体" if level == 1 else "楷体" if level == 2 else "仿宋"
        set_run_font(r_text, east_asia=toc_font, ascii_font="Times New Roman", size=12)

        if idx == len(entries) - 1:
            r_end = p.add_run()
            fld_end = OxmlElement("w:fldChar")
            fld_end.set(qn("w:fldCharType"), "end")
            r_end._r.append(fld_end)

    doc.add_page_break()


def add_overview_page(doc: Document, config: dict[str, Any], attacker_count: str, victim_count: str):
    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_paragraph_spacing(p_title, line=360, line_rule="auto")
    r_title = p_title.add_run("概  览")
    set_run_font(r_title, east_asia="黑体", ascii_font="黑体", size=18, bold=True)

    add_blank_lines(doc, 1)

    rows = [
        ("文档名称", config["report_title"]),
        ("负责人", config.get("owner", "")),
        ("审核人", config.get("reviewer", "")),
        ("完成时间", config.get("complete_date", "")),
        ("事件名称", config.get("event_name", "")),
        ("事件时间", config.get("event_time", "")),
        ("事件类型", config.get("event_type", "")),
        ("事件来源", config.get("event_source", "")),
        ("先验场景", config.get("prior_scenario", "")),
        ("后验场景", config.get("posterior_scenario", "")),
        ("攻击者数量", attacker_count),
        ("受害者数量", victim_count),
    ]

    table = doc.add_table(rows=len(rows), cols=2)
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    set_table_width_dxa(table, width_dxa=8221, col_widths_dxa=[1701, 6520])

    # Match template outer double bottom border on table
    tblPr = table._tbl.tblPr
    tblBorders = tblPr.find(qn("w:tblBorders"))
    if tblBorders is None:
        tblBorders = OxmlElement("w:tblBorders")
        tblPr.append(tblBorders)
    btm = OxmlElement("w:bottom")
    btm.set(qn("w:val"), "double")
    btm.set(qn("w:sz"), "4")
    btm.set(qn("w:space"), "0")
    btm.set(qn("w:color"), "auto")
    tblBorders.append(btm)

    last_idx = len(rows) - 1
    for r_idx, (label, val) in enumerate(rows):
        row = table.rows[r_idx]
        set_row_height_dxa(row, 567, rule="atLeast")
        c0, c1 = row.cells[0], row.cells[1]
        set_cell_width_dxa(c0, 1701)
        set_cell_width_dxa(c1, 6520)
        c0.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        c1.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER

        # Outer double borders matching template TBL[38]
        b0: dict[str, tuple[str, int, str]] = {"left": ("double", 4, "auto")}
        b1: dict[str, tuple[str, int, str]] = {"right": ("double", 4, "auto")}
        if r_idx == 0:
            b0["top"] = ("double", 4, "auto")
            b1["top"] = ("double", 4, "auto")
        if r_idx == last_idx:
            b0["bottom"] = ("double", 4, "auto")
            b1["bottom"] = ("double", 4, "auto")
        set_cell_borders(c0, **b0)
        set_cell_borders(c1, **b1)

        for cell, text in ((c0, label), (c1, val)):
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            set_paragraph_spacing(p, line=360, line_rule="auto", before=0, after=0)
            run = p.add_run("" if text is None else str(text))
            set_run_font(run, east_asia="仿宋", ascii_font="仿宋", size=14)

    doc.add_page_break()


def add_v12_two_col_table(doc: Document, col2_header: str, values: list[str]):
    """Build a 2-column appendix table matching template Tables 1-3 (`序号 | ...`)."""
    data_rows = values if values else [""]
    table = doc.add_table(rows=1 + len(data_rows), cols=2)
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    set_table_width_dxa(table, width_dxa=8221, col_widths_dxa=[1134, 7087])

    # Determine optimal font size: keep template's 16pt for concise IOCs, 14pt if long descriptions
    max_len = max((len(v) for v in values), default=0)
    cell_font_size = 14 if max_len > 36 else 16

    # Header row
    hdr = table.rows[0]
    set_row_height_dxa(hdr, 624, rule="atLeast")
    for idx, (text, width_dxa) in enumerate((("序号", 1134), (col2_header, 7087))):
        cell = hdr.cells[idx]
        set_cell_width_dxa(cell, width_dxa)
        cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        set_paragraph_spacing(p, line=300, line_rule="auto", before=0, after=0)
        run = p.add_run(text)
        set_run_font(run, east_asia="仿宋", ascii_font="Times New Roman", size=16)

    # Data rows
    for row_num, val in enumerate(data_rows, start=1):
        row = table.rows[row_num]
        set_row_height_dxa(row, 520, rule="atLeast")
        c0, c1 = row.cells[0], row.cells[1]
        set_cell_width_dxa(c0, 1134)
        set_cell_width_dxa(c1, 7087)
        c0.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        c1.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER

        p0 = c0.paragraphs[0]
        p0.alignment = WD_ALIGN_PARAGRAPH.CENTER
        set_paragraph_spacing(p0, line=300, line_rule="auto", before=0, after=0)
        r0 = p0.add_run(str(row_num) if val else "")
        set_run_font(r0, east_asia="仿宋", ascii_font="Times New Roman", size=cell_font_size)

        p1 = c1.paragraphs[0]
        p1.alignment = WD_ALIGN_PARAGRAPH.LEFT if max_len > 36 else WD_ALIGN_PARAGRAPH.CENTER
        set_paragraph_spacing(p1, line=300, line_rule="auto", before=0, after=0)
        r1 = p1.add_run(val)
        set_run_font(r1, east_asia="仿宋", ascii_font="Times New Roman", size=cell_font_size)

    return table


def add_detail_table(
    doc: Document,
    headers: list[str],
    rows: list[list[Any]],
    col_widths_dxa: list[int] | None = None,
    font_size: float = 10.5,
):
    """Build a multi-column evidence table styled harmoniously with v1.2 Chinese typography."""
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    if col_widths_dxa:
        set_table_width_dxa(table, width_dxa=sum(col_widths_dxa), col_widths_dxa=col_widths_dxa)

    for c_idx, h in enumerate(headers):
        cell = table.rows[0].cells[c_idx]
        if col_widths_dxa:
            set_cell_width_dxa(cell, col_widths_dxa[c_idx])
        cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        set_cell_shading(cell, "F2F4F7")
        set_cell_margins(cell, top=60, start=90, bottom=60, end=90)
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        set_paragraph_spacing(p, line=280, line_rule="auto", before=0, after=0)
        run = p.add_run(str(h))
        set_run_font(run, east_asia="仿宋", ascii_font="Times New Roman", size=font_size, bold=True)

    for r_idx, rdata in enumerate(rows, start=1):
        row = table.rows[r_idx]
        set_row_height_dxa(row, 400, rule="atLeast")
        for c_idx, val in enumerate(rdata[: len(headers)]):
            cell = row.cells[c_idx]
            if col_widths_dxa:
                set_cell_width_dxa(cell, col_widths_dxa[c_idx])
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
            set_cell_margins(cell, top=50, start=90, bottom=50, end=90)
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER if c_idx == 0 else WD_ALIGN_PARAGRAPH.LEFT
            set_paragraph_spacing(p, line=280, line_rule="auto", before=0, after=0)
            run = p.add_run("" if val is None else str(val))
            set_run_font(run, east_asia="仿宋", ascii_font="Times New Roman", size=font_size)

    return table


def format_stage_heading(idx: int, raw_title: str) -> str:
    title = (raw_title or f"第{to_chinese_number(idx)}阶段分析").strip()
    if title.startswith("（") or title.startswith("("):
        return title
    return f"（{to_chinese_number(idx)}）{title}"


def add_body_title(doc: Document, config: dict[str, Any]):
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_paragraph_spacing(p, line=360, line_rule="auto")
    run = p.add_run(config["body_title"])
    set_run_font(run, east_asia="方正小标宋简体", ascii_font="方正小标宋简体", size=18, bold=False)
    add_blank_lines(doc, 1)


def add_summary(doc: Document, config: dict[str, Any], iocs: list[dict[str, str]], attackers: list[str], victims: list[str]):
    add_v12_heading(doc, "一、概述", level=1)
    summary_paras = normalize_paragraphs(config.get("summary"))
    if not summary_paras:
        event_date = config.get("event_time") or config.get("complete_date") or "XXXX年X月XX日"
        summary_paras = [
            f"{event_date}，中国移动网络攻击溯源平台运营团队发现“{config['event_name']}”相关线索存在异常情况。"
            f"经排查分析，本次事件初步定性为{config['event_type']}。"
            f"经溯源分析，当前共梳理IOC {len(iocs)}个、攻击者相关节点{len(attackers)}个、受害侧线索{len(victims)}个。详情如下："
        ]
    for para in summary_paras:
        add_body_paragraph(doc, para)

    for para in normalize_paragraphs(config.get("threat_background")):
        add_body_paragraph(doc, para)

    findings = normalize_paragraphs(config.get("key_findings"))
    if findings:
        add_body_paragraph(doc, "关键发现如下：")
        for idx, item in enumerate(findings, start=1):
            add_body_paragraph(doc, f"{idx}. {item}")


def add_analysis_sections(
    doc: Document,
    config: dict[str, Any],
    root: Path,
    attack_path_image: Path | None,
    path_edges: list[tuple[str, str, str, str]],
    victim_counts: list[tuple[str, str]],
):
    add_v12_heading(doc, "二、溯源详细过程", level=1)

    for para in normalize_paragraphs(config.get("methodology")):
        add_body_paragraph(doc, para)

    add_body_paragraph(doc, "总体攻击路径图如下：")
    used_images: set[Path] = set()
    figure_num = 1
    if attack_path_image and attack_path_image.exists():
        add_picture(doc, attack_path_image, f"图{figure_num} 总体攻击路径图", width=5.5)
        used_images.add(attack_path_image.resolve())
        figure_num += 1
    for para in normalize_paragraphs(config.get("attack_path_description")):
        add_body_paragraph(doc, para)

    for idx, section in enumerate(config.get("analysis_sections", []), start=1):
        stage_heading = format_stage_heading(idx, section.get("title", ""))
        add_v12_heading(doc, stage_heading, level=2)

        # 1.阶段目标
        add_v12_heading(doc, "1.阶段目标", level=3)
        obj_paras = normalize_paragraphs(section.get("objective")) or ["补充本阶段溯源分析目标。"]
        for para in obj_paras:
            add_body_paragraph(doc, para)

        # 2.分析过程 -> （1）情报分析 / （2）日志分析
        add_v12_heading(doc, "2.分析过程", level=3)

        intel_paras = normalize_paragraphs(section.get("intel_analysis"))
        log_paras = normalize_paragraphs(section.get("log_analysis"))
        legacy_process = normalize_paragraphs(section.get("process"))

        # Backward compatibility: if only legacy `process` is supplied, route it into log_analysis
        if not intel_paras and not log_paras and legacy_process:
            log_paras = legacy_process

        add_v12_heading(doc, "（1）情报分析", level=4)
        for para in intel_paras or ["结合威胁情报平台对本阶段相关IOC开展信誉、标签、历史解析与关联设施查询分析。"]:
            add_body_paragraph(doc, para)

        intel_imgs = find_images(
            root,
            configured_items=section.get("intel_images"),
            keywords=section.get("intel_image_keywords"),
            exclude=used_images,
        )
        for img_path, caption, width in intel_imgs[:3]:
            add_picture(doc, img_path, f"图{figure_num} {caption}", width=width)
            used_images.add(img_path)
            figure_num += 1

        add_v12_heading(doc, "（2）日志分析", level=4)
        for para in log_paras or ["结合DNS、NetFlow及平台告警日志开展交叉验证，确认线索通联关系与扩展方向。"]:
            add_body_paragraph(doc, para)

        log_configured = list(section.get("log_images") or []) + list(section.get("images") or [])
        log_keywords = list(section.get("log_image_keywords") or []) + list(section.get("image_keywords") or [])
        # Also include top-level evidence_images if configured for the first stage
        if idx == 1 and config["artifacts"].get("evidence_images"):
            log_configured.extend(config["artifacts"]["evidence_images"])

        log_imgs = find_images(
            root,
            configured_items=log_configured,
            keywords=log_keywords,
            exclude=used_images,
        )
        for img_path, caption, width in log_imgs[:3]:
            add_picture(doc, img_path, f"图{figure_num} {caption}", width=width)
            used_images.add(img_path)
            figure_num += 1

        if idx == 2 and path_edges:
            add_detail_table(
                doc,
                ["时间", "源节点", "目标节点", "关系说明"],
                [[t, s, d, desc] for t, s, d, desc in path_edges],
                col_widths_dxa=[1800, 1900, 1900, 2621],
                font_size=10.5,
            )
            add_blank_lines(doc, 1, line_twips=240)

        if idx == 3 and victim_counts:
            add_detail_table(
                doc,
                ["受害/访问源IP", "请求次数"],
                [[ip, count] for ip, count in victim_counts],
                col_widths_dxa=[5400, 2821],
                font_size=10.5,
            )
            add_blank_lines(doc, 1, line_twips=240)

        # 3.特征总结
        add_v12_heading(doc, "3.特征总结", level=3)
        summary_items = normalize_paragraphs(section.get("summary")) or [
            "本阶段证据可支撑后续扩展分析，仍需结合资产归属与原始日志上下文持续核验。"
        ]
        if len(summary_items) == 1:
            add_body_paragraph(doc, summary_items[0])
        else:
            for s_idx, item in enumerate(summary_items, start=1):
                prefix = "" if re.match(r"^\d+[\.、]", item) else f"{s_idx}. "
                add_body_paragraph(doc, f"{prefix}{item}")


def add_conclusion(doc: Document, config: dict[str, Any]):
    add_v12_heading(doc, "三、溯源分析结论", level=1)
    conclusion_paras = normalize_paragraphs(config.get("conclusion"))
    if not conclusion_paras:
        conf = config.get("confidence") or "待评估置信度"
        conclusion_paras = [
            f"综合现有IOC、威胁情报、通联路径与日志分析结果，本次事件判定为与“{config['attribution_subject']}”"
            f"相关的安全活动（置信度：{conf}）。如缺少样本哈希、载荷代码相似性或主机取证等强证据，"
            "上述结论仍需结合后续补采材料持续验证。"
        ]
    for para in conclusion_paras:
        add_body_paragraph(doc, para)

    recs = normalize_paragraphs(config.get("recommendations"))
    if recs:
        add_body_paragraph(doc, "处置建议如下：")
        for idx, item in enumerate(recs, start=1):
            prefix = "" if re.match(r"^\d+[\.、]", item) else f"{idx}. "
            add_body_paragraph(doc, f"{prefix}{item}")


def add_appendices(
    doc: Document,
    config: dict[str, Any],
    iocs: list[dict[str, str]],
    attackers: list[str],
    victims: list[str],
    victim_counts: list[tuple[str, str]],
):
    detailed = bool(config.get("detailed_tables", False))

    # 附件一 IOC信息
    add_v12_heading(doc, "附件一 IOC信息", level=1)
    if detailed and iocs:
        add_detail_table(
            doc,
            ["序号", "IOC", "类型", "角色/说明", "证据来源"],
            [[idx, item["value"], item["type"], item["role"] or "待研判", item["source"] or "配置/自动识别"] for idx, item in enumerate(iocs, start=1)],
            col_widths_dxa=[700, 2100, 900, 2521, 2000],
            font_size=10.5,
        )
    else:
        add_v12_two_col_table(doc, "IOC信息", [format_ioc_display(item) for item in iocs])
    add_blank_lines(doc, 1, line_twips=240)

    # 附件二 攻击者数量与列表
    add_v12_heading(doc, "附件二 攻击者数量与列表", level=1)
    add_body_paragraph(doc, f"共涉及{len(attackers)}个攻击者，具体如下：")
    add_v12_two_col_table(doc, "攻击者IP地址或域名", attackers)
    add_blank_lines(doc, 1, line_twips=240)

    # 附件三 受害者数量与列表 (fixes copy-paste typo in raw v1.2 docx template)
    add_v12_heading(doc, "附件三 受害者数量与列表", level=1)
    add_body_paragraph(doc, f"共涉及{len(victims)}个受害者，具体如下：")
    if detailed and victim_counts:
        add_detail_table(
            doc,
            ["序号", "受害者IP地址或域名", "请求次数"],
            [[idx, ip, count] for idx, (ip, count) in enumerate(victim_counts, start=1)],
            col_widths_dxa=[1134, 5287, 1800],
            font_size=10.5,
        )
    else:
        count_map = {ip: cnt for ip, cnt in victim_counts}
        victim_display = [
            f"{v}（请求次数：{count_map[v]}）" if v in count_map and count_map[v] else v
            for v in victims
        ]
        add_v12_two_col_table(doc, "受害者IP地址或域名", victim_display)

    # 可选附件四 参考情报来源
    refs = normalize_paragraphs(config.get("references"))
    if refs:
        add_blank_lines(doc, 1, line_twips=240)
        add_v12_heading(doc, "附件四 参考情报来源", level=1)
        for idx, item in enumerate(refs, start=1):
            add_body_paragraph(doc, f"{idx}. {item}")


def build_toc_entries(config: dict[str, Any]) -> list[tuple[int, str]]:
    entries: list[tuple[int, str]] = [
        (1, "一、概述"),
        (1, "二、溯源详细过程"),
    ]
    for idx, section in enumerate(config.get("analysis_sections", []), start=1):
        entries.append((2, format_stage_heading(idx, section.get("title", ""))))
        entries.append((3, "1.阶段目标"))
        entries.append((3, "2.分析过程"))
        entries.append((3, "3.特征总结"))
    entries.extend(
        [
            (1, "三、溯源分析结论"),
            (1, "附件一 IOC信息"),
            (1, "附件二 攻击者数量与列表"),
            (1, "附件三 受害者数量与列表"),
        ]
    )
    if normalize_paragraphs(config.get("references")):
        entries.append((1, "附件四 参考情报来源"))
    return entries


def to_chinese_number(value: int) -> str:
    numbers = "零一二三四五六七八九十"
    if 1 <= value <= 10:
        return numbers[value]
    return str(value)


def build_report(paths: ReportPaths, config: dict[str, Any]) -> Path:
    attack_path_image = find_attack_path_image(paths.root, config)
    path_graph = find_path_graph(paths.root, config)
    ioc_text = find_ioc_text(paths.root, config)
    victim_csv = find_victim_csv(paths.root, config)

    path_edges = read_path_edges(path_graph)
    victim_counts = read_victim_counts(victim_csv)
    inferred_iocs = read_iocs_from_text(ioc_text)
    iocs = normalize_iocs(config, inferred_iocs)
    attackers = resolve_attackers(config, iocs)
    victims = resolve_victims(config, victim_counts)

    attacker_count = str(config.get("attacker_count") or len(attackers))
    victim_count = str(config.get("victim_count") or len(victims))

    doc = create_base_document(paths.template, config)
    add_cover(doc, config)
    add_toc_page(doc, build_toc_entries(config))
    add_overview_page(doc, config, attacker_count=attacker_count, victim_count=victim_count)
    add_body_title(doc, config)
    add_summary(doc, config, iocs, attackers, victims)
    add_analysis_sections(doc, config, paths.root, attack_path_image, path_edges, victim_counts)
    add_conclusion(doc, config)
    add_appendices(doc, config, iocs, attackers, victims, victim_counts)

    doc.save(paths.output)
    return paths.output


def init_config(path: Path):
    path.write_text(json.dumps(SAMPLE_CONFIG, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Generate a reusable source-attribution DOCX report (v1.2 template).")
    parser.add_argument("--root", default=".", help="Event artifact directory. Defaults to current directory.")
    parser.add_argument("--config", help="JSON config file. Optional; missing fields use defaults.")
    parser.add_argument(
        "--template",
        help=f"Base DOCX template path. Auto-discovers '{TEMPLATE_FILENAME}' when omitted.",
    )
    parser.add_argument("--output", help="Output DOCX path. Defaults to '<report_title>.docx' under root.")
    parser.add_argument("--init-config", help="Write an example config JSON and exit.")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    if args.init_config:
        init_config(Path(args.init_config))
        print(Path(args.init_config).resolve())
        return

    config = load_config(Path(args.config).resolve() if args.config else None)
    template = find_default_template(root, args.template)
    output = resolve_output(root, config, args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    result = build_report(ReportPaths(root=root, output=output, template=template), config)
    print(result)


if __name__ == "__main__":
    main()
