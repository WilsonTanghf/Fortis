"""Generate six synthetic SOC images and independent OCR ground truth."""

import argparse
import hashlib
import json
from pathlib import Path

import PIL
from PIL import Image, ImageDraw, ImageFont

WIDTH, HEIGHT = 1400, 440
CATEGORIES = ("ips", "cves", "domains", "hashes")


def build_scenarios():
    sample_md5 = hashlib.md5(
        b"fortis-synthetic-ocr-benchmark-v1",
        usedforsecurity=False,
    ).hexdigest()

    sample_sha256 = hashlib.sha256(
        b"fortis-synthetic-ocr-benchmark-v1"
    ).hexdigest()

    # filename, title, dark background, body lines, expected values
    return [
        (
            "01_network_inventory.png",
            "NETWORK INVENTORY",
            False,
            [
                "Edge VIP: 203.0.113.45 | Internal gateway: 10.10.1.1",
                "Proxy host: proxy-01.example.com | IP: 192.168.10.50",
                "Vulnerability reference: CVE-2024-10441",
                "Database asset: 10.10.20.14 | Review status: pending",
            ],
            {
                "ips": [
                    "203.0.113.45", "10.10.1.1",
                    "192.168.10.50", "10.10.20.14",
                ],
                "cves": ["CVE-2024-10441"],
                "domains": ["proxy-01.example.com"],
            },
        ),
        (
            "02_firewall_alert_log.png",
            "FIREWALL ALERT",
            True,
            [
                "2026-11-18T14:22:09Z DENY TCP SRC=192.0.2.34",
                "DST=172.16.5.12 DPT=8080 | Ref: CVE-2023-50164",
                "Blocked destination: update-gateway.example.net",
                "Asset review queued: 172.16.5.12",
            ],
            {
                "ips": ["192.0.2.34", "172.16.5.12"],
                "cves": ["CVE-2023-50164"],
                "domains": ["update-gateway.example.net"],
            },
        ),
        (
            "03_endpoint_triage.png",
            "ENDPOINT TRIAGE",
            False,
            [
                "Artifact filename: sample_update.exe",
                f"Synthetic MD5: {sample_md5}",
                f"Synthetic SHA-256: {sample_sha256}",
                "Vulnerability reference: CVE-2021-44228",
                "Remote address: 198.51.100.156 | Interval: 60s",
            ],
            {
                "ips": ["198.51.100.156"],
                "cves": ["CVE-2021-44228"],
                "hashes": [sample_md5, sample_sha256],
            },
        ),
        (
            "04_vulnerability_summary.png",
            "VULNERABILITY REVIEW",
            False,
            [
                "Asset label: vpn-gateway.example.org",
                "Address: 198.51.100.88 | Owner: SOC Tier-2",
                "Review references: CVE-2024-3400 and CVE-2023-4966",
                "Asset-to-vulnerability applicability: not verified",
            ],
            {
                "ips": ["198.51.100.88"],
                "cves": ["CVE-2024-3400", "CVE-2023-4966"],
                "domains": ["vpn-gateway.example.org"],
            },
        ),
        (
            "05_email_header_trace.png",
            "EMAIL HEADER REVIEW",
            False,
            [
                "Received: from mail-review.example.com (192.0.2.52)",
                "X-Originating-IP: 192.0.2.52",
                "Attachment filename: invoice_2026.pdf.exe",
                "Investigation reference: CVE-2023-23397",
            ],
            {
                "ips": ["192.0.2.52"],
                "cves": ["CVE-2023-23397"],
                "domains": ["mail-review.example.com"],
            },
        ),
        (
            "06_negative_control.png",
            "NEGATIVE CONTROL",
            False,
            [
                "System status: normal | Open incidents: 0",
                "Invalid address token: 999.999.999.999",
                "Short hex token: deadbeef | Asset ticket: 20261118",
                "Long numeric token: 12345678901234567890123456789012",
                "Patch compliance: 100% | Observation window: 24 hours",
            ],
            {},
        ),
    ]


def load_fonts(font_path=None):
    if font_path:
        candidates = [Path(font_path).expanduser()]
    else:
        candidates = [
            Path("C:/Windows/Fonts/consola.ttf"),
            Path("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
            Path(
                "/usr/share/fonts/truetype/liberation2/"
                "LiberationMono-Regular.ttf"
            ),
            Path("/System/Library/Fonts/Menlo.ttc"),
        ]

    for path in candidates:
        if path.is_file():
            fonts = [
                ImageFont.truetype(str(path), size)
                for size in (24, 20, 15)
            ]
            return path.name, fonts

    raise FileNotFoundError(
        "Font not found. Provide a valid path using --font-path."
    )


def draw_text(draw, position, text, font, color, bounds):
    box = draw.textbbox(position, text, font=font)
    left, top, right, bottom = bounds

    if (
        box[0] < left or box[1] < top
        or box[2] > right or box[3] > bottom
    ):
        raise ValueError(
            f"Text exceeds its allowed area: {text!r} "
            f"box={box} bounds={bounds}"
        )

    draw.text(position, text, font=font, fill=color)


def generate(out_dir, font_path=None, overwrite=False):
    scenarios = build_scenarios()
    out_dir = Path(out_dir).expanduser().resolve()
    gt_path = out_dir / "ocr_ground_truth.json"

    targets = [out_dir / item[0] for item in scenarios] + [gt_path]
    if not overwrite and any(path.exists() for path in targets):
        raise FileExistsError(
            "Output files exist. Use a new folder or --overwrite."
        )

    font_name, fonts = load_fonts(font_path)
    title_font, body_font, footer_font = fonts
    rendered = []
    records = []

    for filename, title, dark, lines, expected in scenarios:
        background = (30, 34, 42) if dark else (245, 248, 252)
        foreground = (225, 233, 242) if dark else (20, 30, 50)

        image = Image.new("RGB", (WIDTH, HEIGHT), background)
        draw = ImageDraw.Draw(image)

        draw.rectangle(
            (15, 15, WIDTH - 16, HEIGHT - 16),
            outline=(100, 116, 139),
            width=2,
        )
        draw_text(
            draw, (40, 32), f"SYNTHETIC SOC - {title}",
            title_font, foreground, (30, 20, WIDTH - 35, 85),
        )
        draw.line(
            (35, 88, WIDTH - 35, 88),
            fill=(148, 163, 184), width=2,
        )

        for index, text in enumerate(lines):
            y = 115 + index * 52
            draw_text(
                draw, (40, y), text, body_font, foreground,
                (30, y - 4, WIDTH - 35, y + 48),
            )

        draw_text(
            draw, (40, HEIGHT - 55),
            "SYNTHETIC BENCHMARK - NOT A LIVE INCIDENT",
            footer_font, foreground,
            (30, HEIGHT - 65, WIDTH - 35, HEIGHT - 25),
        )

        rendered.append((filename, image))
        records.append({
            "filename": filename,
            "image_path": filename,
            "expected_iocs": {
                category: expected.get(category, [])
                for category in CATEGORIES
            },
        })

    # Only write images after every layout has passed its checks.
    out_dir.mkdir(parents=True, exist_ok=True)
    for (filename, image), record in zip(rendered, records):
        image_file = out_dir / filename
        image.save(image_file, format="PNG")
        record["image_sha256"] = hashlib.sha256(
            image_file.read_bytes()
        ).hexdigest()

    manifest = {
        "dataset_version": "1.2.0",
        "synthetic": True,
        "sample_count": len(records),
        "font": font_name,
        "pillow_version": PIL.__version__,
        "image_size": [WIDTH, HEIGHT],
        "notes": [
            "Development dataset; not an independent real-world benchmark.",
            "Scenario labels are fictional, not verified threat intelligence.",
            "Duplicate indicators count once per image.",
            "The OCR extractor must not read this answer file.",
            "Image hashes depend on font and Pillow version; "
            "regenerating on another system may change them.",
        ],
        "records": records,
    }

    gt_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(f"[OK] Generated {len(records)} images in: {out_dir}")
    print(f"[OK] Ground truth: {gt_path}")
    print(f"[OK] Font: {font_name}")
    return out_dir


def main(argv=None):
    # This file lives in <repo>/evaluation/ocr_ioc/, so the repo root is parents[2].
    script_file = globals().get("__file__")
    root = (
        Path(script_file).resolve().parents[2]
        if script_file else Path.cwd()
    )

    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--out-dir", type=Path,
        default=root / "evaluation/datasets/ocr_ioc_synthetic",
    )
    parser.add_argument("--font-path", type=Path)
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args(argv)

    return generate(args.out_dir, args.font_path, args.overwrite)


if __name__ == "__main__":
    if "get_ipython" in globals():
        main([])
    else:
        main()