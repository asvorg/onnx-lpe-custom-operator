#!/usr/bin/env python3

import argparse
import json
import re
import sys
from pathlib import Path
from dataclasses import dataclass, asdict

SKIP_DIRS = {
    ".git", ".venv", "venv", "node_modules",
    "__pycache__", "build", "dist", "target"
}

EXTENSIONS = {
    ".py", ".pyi", ".c", ".h", ".cpp", ".cc",
    ".hpp", ".hxx", ".cs", ".go", ".js",
    ".ts", ".java", ".kt", ".rs"
}


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    code: str
    description: str


RULES = [
    (
        "ONNX_CUSTOM_OP_LOAD",
        "HIGH",
        r"\b(?:register_custom_ops_library|RegisterCustomOpsLibrary)\s*\(",
        "ONNX Runtime custom operator library registration."
    ),
    (
        "PYTHON_NATIVE_LOAD",
        "HIGH",
        r"\b(?:ctypes\s*\.\s*)?(?:CDLL|PyDLL|WinDLL|OleDLL)\s*\(",
        "Python native library loading."
    ),
    (
        "POSIX_DLOPEN",
        "HIGH",
        r"\b(?:dlopen|android_dlopen_ext)\s*\(",
        "POSIX dynamic library loading."
    ),
    (
        "WINDOWS_LOADLIBRARY",
        "HIGH",
        r"\b(?:LoadLibraryA|LoadLibraryW|LoadLibraryExA|LoadLibraryExW)\s*\(",
        "Windows dynamic library loading."
    ),
    (
        "GENERIC_LIBRARY_LOAD",
        "MEDIUM",
        r"\b(?:load_library|loadLibrary|loadLib)\s*\(",
        "Potential dynamic library loading helper."
    ),
    (
        "ONNX_INFERENCE_SESSION",
        "INFO",
        r"\bInferenceSession\s*\(",
        "ONNX Runtime inference session creation."
    ),
    (
        "MODEL_UPLOAD",
        "MEDIUM",
        r"\b(?:UploadFile|FileStorage|IFormFile|MultipartFile|"
        r"request\.files|request\.form)\b",
        "Possible uploaded-file handling."
    ),
    (
        "USER_CONTROLLED_PATH",
        "LOW",
        r"\b(?:uploaded_file|upload_file|file_path|library_path|"
        r"model_path|filename|file_name)\b",
        "Potentially user-controlled file path."
    ),
]


def is_comment(line):
    stripped = line.strip()

    prefixes = (
        "#",
        "//",
        "/*",
        "*",
        "*/"
    )

    return stripped.startswith(prefixes)


def scan_file(path, root, max_size):
    findings = []

    try:
        if path.stat().st_size > max_size:
            return findings

        content = path.read_text(
            encoding="utf-8",
            errors="replace"
        )

    except OSError:
        return findings

    for line_number, line in enumerate(
        content.splitlines(),
        start=1
    ):

        if is_comment(line):
            continue

        for rule, severity, pattern, description in RULES:

            if re.search(pattern, line, re.IGNORECASE):

                findings.append(
                    Finding(
                        rule=rule,
                        severity=severity,
                        file=str(path.relative_to(root)),
                        line=line_number,
                        code=line.strip()[:300],
                        description=description
                    )
                )

    return findings


def scan_directory(root, max_size):
    findings = []
    scanned = 0

    for path in root.rglob("*"):

        if not path.is_file():
            continue

        if any(part in SKIP_DIRS for part in path.parts):
            continue

        if path.suffix.lower() not in EXTENSIONS:
            continue

        scanned += 1

        findings.extend(
            scan_file(path, root, max_size)
        )

    return findings, scanned


def analyze_findings(findings):

    rule_ids = {
        finding.rule for finding in findings
    }

    notes = []

    if (
        "ONNX_CUSTOM_OP_LOAD" in rule_ids
        and (
            "MODEL_UPLOAD" in rule_ids
            or "USER_CONTROLLED_PATH" in rule_ids
        )
    ):
        notes.append(
            "Custom operator loading and potential untrusted "
            "file handling both exist. Investigate whether "
            "untrusted input can reach the library loader."
        )

    if "ONNX_CUSTOM_OP_LOAD" in rule_ids:

        notes.append(
            "Review custom operator registration. Ensure "
            "library paths are trusted, integrity-verified "
            "and not controlled by untrusted users."
        )

    return notes


def print_results(root, findings, scanned):

    print("=" * 65)
    print("          ONNX CUSTOM OPERATOR SECURITY SCANNER")
    print("=" * 65)

    print(f"\nTarget: {root}")
    print(f"Files scanned: {scanned}")
    print(f"Findings: {len(findings)}")

    print("\n" + "-" * 65)

    for finding in findings:

        print(
            f"\n[{finding.severity}] "
            f"{finding.rule}"
        )

        print(
            f"File: {finding.file}:{finding.line}"
        )

        print(
            f"Description: {finding.description}"
        )

        print(
            f"Code: {finding.code}"
        )

    notes = analyze_findings(findings)

    if notes:

        print("\n" + "=" * 65)
        print("SECURITY REVIEW NOTES")
        print("=" * 65)

        for note in notes:
            print(f"\n[!] {note}")

    if not findings:

        print("\nNo matching patterns found.")

    print("\n" + "=" * 65)
    print("Scan complete.")
    print("Findings require manual verification.")
    print("=" * 65)


def main():

    parser = argparse.ArgumentParser(
        description="Static ONNX custom operator security scanner."
    )

    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Directory to scan."
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON."
    )

    parser.add_argument(
        "--max-size",
        type=int,
        default=2_000_000,
        help="Maximum file size in bytes."
    )

    args = parser.parse_args()

    root = Path(args.target).expanduser().resolve()

    if not root.exists() or not root.is_dir():

        print(
            f"Invalid directory: {root}",
            file=sys.stderr
        )

        return 2

    findings, scanned = scan_directory(
        root,
        args.max_size
    )

    if args.json:

        output = {
            "target": str(root),
            "files_scanned": scanned,
            "finding_count": len(findings),
            "findings": [
                asdict(finding)
                for finding in findings
            ],
            "review_notes": analyze_findings(findings)
        }

        print(
            json.dumps(output, indent=4)
        )

    else:

        print_results(
            root,
            findings,
            scanned
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
