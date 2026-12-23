import os
import re
import stat
import tempfile

PATCH_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES_DIR = os.path.join(PATCH_ROOT, "patches", "files")


def checked_rewrite(path, pairs):
    """Accept a pristine file or the complete expected result, never a partial patch."""
    with open(path, encoding="utf-8") as f:
        code = f.read()
    complete = all(code.count(new) == 1 and old not in code.replace(new, "", 1) for old, new in pairs)
    if complete:
        return code
    for old, new in pairs:
        if code.count(old) != 1 or new in code:
            raise RuntimeError(f"{path}: missing, repeated or partially applied patch at {old[:84]!r}")
        code = code.replace(old, new, 1)
    return code


def read_template_file(rel_path: str) -> str:
    src = os.path.join(FILES_DIR, *rel_path.split("/"))
    if not os.path.isfile(src):
        raise RuntimeError(f"❌ 缺少模板文件: {src}")
    with open(src, "r", encoding="utf-8") as f:
        return f.read()


def install_go_file(template_rel: str, dest_path: str) -> str:
    """将 patches/files/<template_rel> 安全写入目标 Go 路径（存在时走事务替换）。"""
    text = read_template_file(template_rel)
    os.makedirs(os.path.dirname(os.path.abspath(dest_path)), exist_ok=True)
    if os.path.exists(dest_path):
        write_text_transaction({dest_path: text})
    else:
        with open(dest_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    return text


def install_go_dir(template_subdir: str, dest_dir: str) -> list[str]:
    """将 patches/files/<template_subdir> 下所有 .go 文件同步到 dest_dir。"""
    src_dir = os.path.join(FILES_DIR, *template_subdir.split("/"))
    if not os.path.isdir(src_dir):
        raise RuntimeError(f"❌ 缺少独立 Go 模块目录: {src_dir}")
    os.makedirs(dest_dir, exist_ok=True)
    copied = []
    for fn in sorted(os.listdir(src_dir)):
        if not fn.endswith(".go"):
            continue
        install_go_file(f"{template_subdir}/{fn}", os.path.join(dest_dir, fn))
        copied.append(fn)
    return copied


def write_text_transaction(updates):
    """先准备所有文件，写入失败时恢复已替换文件；不承诺跨文件断电原子性。"""
    staged = []
    installed = []
    try:
        for path, text in updates.items():
            with open(path, "rb") as f:
                original = f.read()
            encoded = text.encode("utf-8")
            if original == encoded:
                continue
            pair = []
            for data in (encoded, original):
                fd, tmp = tempfile.mkstemp(prefix=".patch_stage_", dir=os.path.dirname(os.path.abspath(path)))
                staged.append(tmp)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                os.chmod(tmp, stat.S_IMODE(os.stat(path).st_mode))
                pair.append(tmp)
            installed.append((path, pair[0], pair[1], False))
        for idx, (path, new_tmp, old_tmp, _) in enumerate(installed):
            os.replace(new_tmp, path)
            installed[idx] = (path, new_tmp, old_tmp, True)
    except Exception as exc:
        failed = []
        for path, _, old_tmp, changed in reversed(installed):
            if changed:
                try:
                    os.replace(old_tmp, path)
                except OSError:
                    failed.append(path)
        if failed:
            # 保留回滚副本，便于手动恢复。
            staged = [p for p in staged if not any(p == old for path, _, old, changed in installed if path in failed)]
            raise RuntimeError(f"补丁写入失败，以下文件需用 .patch_stage_ 副本恢复: {failed}") from exc
        raise
    finally:
        for tmp in staged:
            if os.path.exists(tmp):
                os.remove(tmp)


def normalize_authenticated_rx_hook(code):
    """升级旧版统计调用，保证每个通过防重放的包只统计一次。"""
    code = re.sub(
        r"(?m)^[ \t]*RecordAuthenticatedRx\([^\n;]*\)[ \t]*(?://[^\n]*)?\n?",
        "",
        code,
    )
    if "RecordAuthenticatedRx(" in code:
        raise RuntimeError("发现无法识别的 RecordAuthenticatedRx 调用，请使用干净的 WireGuard 源码")
    anchor = (
        "\t\t\tif !elem.keypair.replayFilter.ValidateCounter(elem.counter, RejectAfterMessages) {\n"
        "\t\t\t\tcontinue\n"
        "\t\t\t}"
    )
    if code.count(anchor) != 1:
        raise RuntimeError("WireGuard ValidateCounter 锚点不唯一或缺失，停止统计补丁")
    return code.replace(
        anchor,
        anchor + "\n\t\t\tRecordAuthenticatedRx(device, elem.keypair, elem.counter) // [WG-BORINGTUN-LOSS-V5.9.10]",
        1,
    )


def add_wg_dial_budget(code):
    """为并发拨号注入预算；已注入时核对完整实现，拒绝混用旧预算。"""
    anchor = "\t\t\t\tc, err := tnet.DialContextTCPAddrPort(raceCtx, target)"
    replacement = (
        "\t\t\t\t// [WG-DIAL-BUDGET-V5.9.10] [WG-SPEED-V5.9.12] 每地址最多 4 秒，并为后续批次保留时间\n"
        "\t\t\t\tattemptTimeout := 4 * time.Second\n"
        "\t\t\t\tif deadline, ok := raceCtx.Deadline(); ok {\n"
        "\t\t\t\t\twaves := (len(addrs) - targetIdx + maxConc - 1) / maxConc\n"
        "\t\t\t\t\tattemptTimeout = min(attemptTimeout, time.Until(deadline)/time.Duration(waves))\n"
        "\t\t\t\t}\n"
        "\t\t\t\tdialCtx, dialCancel := context.WithTimeout(raceCtx, attemptTimeout)\n"
        "\t\t\t\tc, err := tnet.DialContextTCPAddrPort(dialCtx, target)\n"
        "\t\t\t\tdialCancel()"
    )
    if "[WG-DIAL-BUDGET-V5.9.10]" in code:
        compact = re.sub(r"\s+", "", code)
        if compact.count(re.sub(r"\s+", "", replacement)) != 1 or anchor in code:
            raise RuntimeError("WireGuard 拨号预算补丁不完整，请使用干净源码重试")
        return code
    if code.count(anchor) != 1:
        raise RuntimeError("未找到唯一的 V5.9.9 WireGuard 拨号锚点，请使用干净源码重试")
    return code.replace(anchor, replacement, 1)


def fix_wg_dns_context_errors(code):
    """Singleflight 的独立等待者仍返回可识别的 DNS 错误，并保留取消原因。"""
    start = "func (tnet *Net) LookupContextHost(ctx context.Context, host string) ([]string, error) {"
    end = "func (tnet *Net) lookupHostInner(ctx context.Context, host string) ([]string, error) {"
    if code.count(start) != 1 or code.count(end) != 1:
        raise RuntimeError("未找到唯一的 WireGuard DNS singleflight 函数，停止修补错误类型")
    begin = code.index(start)
    finish = code.index(end, begin)
    wrapper = code[begin:finish]
    old = "return nil, ctx.Err()"
    new = "return nil, &net.DNSError{UnwrapErr: ctx.Err(), Err: ctx.Err().Error(), Name: host, IsTimeout: ctx.Err() == context.DeadlineExceeded}"
    compact = re.sub(r"\s+", "", wrapper)
    if wrapper.count(old) == 2 and compact.count(re.sub(r"\s+", "", new)) == 0:
        wrapper = wrapper.replace(old, new)
    elif wrapper.count(old) != 0 or compact.count(re.sub(r"\s+", "", new)) != 2:
        raise RuntimeError("WireGuard DNS 等待路径不完整，请使用干净源码重建")
    return code[:begin] + wrapper + code[finish:]
