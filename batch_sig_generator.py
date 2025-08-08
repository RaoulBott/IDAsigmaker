#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
batch_sig_generator.py — cross-platform (Linux/Windows)
Generates IDA .sig from:
  - .a  (ELF): pelf  -> .pat -> sigmake -> .sig
  - .lib(COFF): pcf  -> .pat -> sigmake -> .sig
"""

from __future__ import annotations
import datetime as dt
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# ============================================================
# >> CONFIGURATION <<  — 修改这些路径即可
# ------------------------------------------------------------
# 1) IDA 安装根目录（推荐只改这个；工具路径会自动推断）
#    也可用环境变量 IDA_HOME 覆盖
if platform.system() == "Windows":
    IDA_HOME = Path(os.environ.get("IDA_HOME", r"C:\Program Files\IDA Professional 9.1"))
else:
    IDA_HOME = Path(os.environ.get("IDA_HOME", "/opt/ida"))

# 2) 输入/输出目录
LIBS_DIR = Path(r"/path/to/your/libs")      # 放 .a / .lib 的目录
OUT_DIR  = Path(r"/path/to/your/sig_out")   # 输出 .sig 的目录

# 3) 仅用于命名标签（不影响生成）
ARCH = "x64"

# 可选：若你想手动指定工具，可在此直接写死完整路径（留空则自动搜索）
PELF_PATH_OVERRIDE    = None  # 例如 Path(r"C:\Program Files\IDA Professional 9.1\tools\flair\pelf.exe")
PCF_PATH_OVERRIDE     = None
SIGMAKE_PATH_OVERRIDE = None
# ============================================================

# ---------------- internal helpers ----------------
IS_WIN = platform.system() == "Windows"

def _exe(name: str) -> str:
    return f"{name}.exe" if IS_WIN else name

def _candidate_flair_dirs(root: Path) -> list[Path]:
    # 常见布局：<IDA>/tools/flair[/bin]
    cands = [
        root / "tools" / "flair",
        root / "tools" / "flair" / "bin",
        root / "flair",                 # 少数旧包
        root / "flair" / "bin",
    ]
    # 去重并仅保留存在的
    seen, out = set(), []
    for p in cands:
        if p not in seen and p.exists():
            out.append(p)
            seen.add(p)
    return out

def _find_tool(name: str) -> Path | None:
    # 手动 override 优先
    override = {
        "pelf": PELF_PATH_OVERRIDE,
        "pcf": PCF_PATH_OVERRIDE,
        "sigmake": SIGMAKE_PATH_OVERRIDE,
    }.get(name)
    if override:
        return Path(override)

    exe = _exe(name)
    # 环境变量 FLAIR_PATH / IDA_FLAIR 可直接指向工具目录
    flair_env = os.environ.get("FLAIR_PATH") or os.environ.get("IDA_FLAIR")
    dirs = []
    if flair_env:
        p = Path(flair_env)
        dirs += [p, p / "bin"]
    dirs += _candidate_flair_dirs(IDA_HOME)

    for d in dirs:
        cand = d / exe
        if cand.exists():
            return cand.resolve()
    return None

def _run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    # shell=False + 列表参数，可安全处理带空格路径
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)

def _clean_exc_file(exc_path: Path) -> None:
    lines = exc_path.read_text(errors="ignore").splitlines()
    exc_path.write_text("\n".join(ln for ln in lines if not ln.lstrip().startswith(";")))

def _gen_pat_with_pelf(inp: Path, pat_path: Path, cwd: Path, pelf_path: Path) -> bool:
    """兼容不同 pelf 行为：优先 <in> <out.pat>，失败回退 stdout。"""
    tried: list[tuple[str, subprocess.CompletedProcess[str]]] = []

    cp = _run([str(pelf_path), inp.name, pat_path.name], cwd)
    tried.append(("pelf_with_out", cp))
    if cp.returncode == 0 and pat_path.exists():
        return True

    cp = _run([str(pelf_path), inp.name], cwd)
    tried.append(("pelf_stdout", cp))
    if cp.returncode == 0 and (cp.stdout or "").strip():
        pat_path.write_text(cp.stdout)
        if pat_path.exists():
            return True

    for mode, proc in tried:
        if proc.returncode != 0:
            sys.stderr.write(f"[pelf:{mode}] rc={proc.returncode}\n{proc.stderr}\n")
    return False

def _gen_pat_with_pcf(inp: Path, pat_path: Path, cwd: Path, pcf_path: Path) -> bool:
    cp = _run([str(pcf_path), inp.name], cwd)
    if cp.returncode != 0:
        sys.stderr.write(f"[pcf] rc={cp.returncode}\n{cp.stderr}\n")
    return pat_path.exists()

def _sigmake(pat_name: str, sig_name: str, cwd: Path, sigmake_path: Path) -> tuple[bool, str]:
    cp = _run([str(sigmake_path), f"-n{sig_name}", pat_name, sig_name], cwd)
    if cp.returncode != 0:
        sys.stderr.write(f"[sigmake] rc={cp.returncode}\n{cp.stderr}\n")
    return (cp.returncode == 0, cp.stderr or cp.stdout or "")

def _process_one(lib_path: Path, temp_dir: Path, out_dir: Path,
                 pelf: Path | None, pcf: Path | None, sigmake: Path) -> bool:
    """处理单个 .a/.lib，成功返回 True"""
    renamed = temp_dir / f"{lib_path.stem}_{ARCH}{lib_path.suffix}"
    shutil.copy2(lib_path, renamed)

    pat_path = renamed.with_suffix(".pat")
    suffix = lib_path.suffix.lower()

    if suffix == ".a":
        if not pelf:
            print(f"    ✖ 缺少 pelf，无法处理 ELF 静态库: {lib_path.name}")
            return False
        print(f"[+] pelf   : {renamed.name}")
        ok = _gen_pat_with_pelf(renamed, pat_path, temp_dir, pelf)
    elif suffix == ".lib":
        if not pcf:
            print(f"    ✖ 缺少 pcf，无法处理 COFF 静态库: {lib_path.name}")
            return False
        print(f"[+] pcf    : {renamed.name}")
        ok = _gen_pat_with_pcf(renamed, pat_path, temp_dir, pcf)
    else:
        print(f"    ✖ 未知库类型: {lib_path.name}")
        return False

    if not ok or not pat_path.exists():
        print("    ✖ 生成 .pat 失败")
        return False

    sig_path = renamed.with_suffix(".sig")
    sig_tag = f"{lib_path.stem}_{ARCH}"
    print(f"[+] sigmake: {sig_path.name}")
    ok, _ = _sigmake(pat_path.name, sig_path.name, temp_dir, sigmake)

    if not ok:
        # 冲突时会生成 .exc，再清理注释重试一次
        exc_path = renamed.with_suffix(".exc")
        if exc_path.exists():
            print("    ⚠ collisions – auto-skip and retry")
            _clean_exc_file(exc_path)
            ok, _ = _sigmake(pat_path.name, sig_path.name, temp_dir, sigmake)

    if not ok or not sig_path.exists():
        print("    ✖ sigmake 失败")
        return False

    shutil.copy2(sig_path, out_dir / sig_path.name)
    return True

def main() -> None:
    # 查找工具
    pelf    = _find_tool("pelf")
    pcf     = _find_tool("pcf")
    sigmake = _find_tool("sigmake")

    # 至少需要 sigmake；同时必须具备 pelf 或 pcf 之一
    if not sigmake or not sigmake.is_file():
        sys.exit("Error: sigmake not found（检查 IDA_HOME 或环境变量 FLAIR_PATH/IDA_FLAIR）")
    if not ((pelf and pelf.is_file()) or (pcf and pcf.is_file())):
        sys.exit("Error: neither pelf nor pcf found（至少需要其一，建议两者都可用）")

    if not LIBS_DIR.is_dir():
        sys.exit(f"Error: LIBS_DIR does not exist -> {LIBS_DIR}")

    OUT_DIR.mkdir(parents=True, exist_ok=True)

    # 工作目录
    temp_dir = Path(tempfile.mkdtemp(prefix="sigbatch_" + dt.datetime.now().strftime("%Y%m%d_%H%M%S_")))
    print(f"[*] Working directory: {temp_dir}\n")

    # 同时扫描 .a 和 .lib（含大写后缀）
    lib_files = sorted(list(LIBS_DIR.glob("*.a")) + list(LIBS_DIR.glob("*.A")) +
                       list(LIBS_DIR.glob("*.lib")) + list(LIBS_DIR.glob("*.LIB")))
    total = len(lib_files)
    successes: list[str] = []
    failures: list[str] = []

    for lib in lib_files:
        ok = _process_one(lib, temp_dir, OUT_DIR, pelf, pcf, sigmake)
        (successes if ok else failures).append(lib.name)

    # 汇总
    now_str = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print("\n================ SUMMARY ================")
    print(f"Time            : {now_str}")
    print(f"Platform        : {platform.system()} {platform.release()}")
    print(f"IDA_HOME        : {IDA_HOME.resolve() if IDA_HOME else 'N/A'}")
    print(f"Input directory : {LIBS_DIR.resolve()}")
    print(f"Output directory: {OUT_DIR.resolve()}")
    print(f"Total libs      : {total}")
    print(f"Succeeded       : {len(successes)}")
    print(f"Failed          : {len(failures)}")
    if failures:
        print("Failed libs     :")
        for name in failures:
            print(f"  - {name}")

    shutil.rmtree(temp_dir, ignore_errors=True)
    print("\n[*] Temporary directory removed – done.")

if __name__ == "__main__":
    main()
