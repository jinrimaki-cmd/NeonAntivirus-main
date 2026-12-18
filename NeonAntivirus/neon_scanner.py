import hashlib
import os
import shutil
import subprocess
from pathlib import Path
from typing import Callable, Dict, List, Optional

EICAR_STRING = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

# Adiciona aqui hashes SHA-256 conhecidos (em minúsculas) para testes ou assinaturas locais
KNOWN_MALWARE_HASHES = {
    EICAR_SHA256,
}

# Padrões de bytes/assinaturas conhecidas
KNOWN_SIGNATURES = [
    ("EICAR-Test-File", EICAR_STRING),
]


class NeonScanner:
    def __init__(self, max_signature_bytes: int = 16 * 1024 * 1024):
        self.max_signature_bytes = max_signature_bytes
        self.clamscan_exe = self._find_clamscan()

    @staticmethod
    def _find_clamscan() -> Optional[str]:
        from_path = shutil.which("clamscan")
        if from_path:
            return from_path

        candidate_paths = [
            r"C:\Program Files\ClamAV\clamscan.exe",
            r"C:\Program Files (x86)\ClamAV\clamscan.exe",
        ]
        for path in candidate_paths:
            if os.path.isfile(path):
                return path
        return None

    @staticmethod
    def _compute_sha256(file_path: Path, chunk_size: int = 1024 * 1024) -> str:
        digest = hashlib.sha256()
        with file_path.open("rb") as handle:
            while True:
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest().lower()

    def _scan_file_local(self, file_path: Path) -> Optional[Dict[str, str]]:
        try:
            file_size = file_path.stat().st_size
        except OSError as exc:
            return {
                "path": str(file_path),
                "status": "error",
                "reason": f"Erro ao aceder ao ficheiro: {exc}",
            }

        try:
            file_hash = self._compute_sha256(file_path)
        except OSError as exc:
            return {
                "path": str(file_path),
                "status": "error",
                "reason": f"Sem permissão ou bloqueado na leitura: {exc}",
            }

        if file_hash in KNOWN_MALWARE_HASHES:
            return {
                "path": str(file_path),
                "status": "threat",
                "threat_name": f"HashMatch.{file_hash[:12]}",
                "engine": "Neon-SHA256",
            }

        if 0 < file_size <= self.max_signature_bytes:
            try:
                content = file_path.read_bytes()
                for sig_name, sig_bytes in KNOWN_SIGNATURES:
                    if sig_bytes in content:
                        return {
                            "path": str(file_path),
                            "status": "threat",
                            "threat_name": sig_name,
                            "engine": "Neon-Signature",
                        }
            except OSError:
                pass

        return None

    def _run_clamav_scan(self, target_path: Path) -> List[Dict[str, str]]:
        if not self.clamscan_exe:
            return []

        findings: List[Dict[str, str]] = []
        cmd = [self.clamscan_exe, "-r", "--no-summary", str(target_path)]

        try:
            completed = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=300,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return [
                {
                    "path": str(target_path),
                    "status": "error",
                    "reason": f"Falha ao executar ClamAV: {exc}",
                }
            ]

        for line in completed.stdout.splitlines():
            if line.endswith(" FOUND"):
                body = line[: -len(" FOUND")]
                if ":" in body:
                    detected_path, threat_label = body.rsplit(":", 1)
                    findings.append(
                        {
                            "path": detected_path.strip(),
                            "status": "threat",
                            "threat_name": threat_label.strip(),
                            "engine": "ClamAV",
                        }
                    )
        return findings

    def scan_target(
        self,
        target: str,
        scan_type: str = "custom",
        progress_callback: Optional[Callable[[int, int, str], None]] = None,
    ) -> Dict[str, object]:
        target_path = Path(target)
        if not target_path.exists():
            return {
                "status": "error",
                "scan_type": scan_type,
                "target": str(target_path),
                "scanned_files": 0,
                "threats_found": 0,
                "threats": [],
                "errors": [{"path": str(target_path), "reason": "Caminho inexistente"}],
                "clamav_used": False,
                "message": f"Caminho inexistente: {target_path}",
            }

        files_to_scan: List[Path] = []
        if target_path.is_file():
            files_to_scan.append(target_path)
        else:
            for root, _, filenames in os.walk(target_path):
                for name in filenames:
                    files_to_scan.append(Path(root) / name)

        total = len(files_to_scan)
        threats: List[Dict[str, str]] = []
        errors: List[Dict[str, str]] = []
        seen_keys = set()

        for index, file_path in enumerate(files_to_scan, start=1):
            if progress_callback:
                progress_callback(index, total, str(file_path))

            result = self._scan_file_local(file_path)
            if result is None:
                continue
            if result["status"] == "threat":
                key = (result["path"], result["threat_name"])
                if key not in seen_keys:
                    seen_keys.add(key)
                    threats.append(result)
            elif result["status"] == "error":
                errors.append(result)

        clamav_used = bool(self.clamscan_exe)
        if clamav_used:
            for item in self._run_clamav_scan(target_path):
                if item["status"] == "threat":
                    key = (item["path"], item["threat_name"])
                    if key not in seen_keys:
                        seen_keys.add(key)
                        threats.append(item)
                elif item["status"] == "error":
                    errors.append(item)

        threats_count = len(threats)
        engine_label = "Neon + ClamAV" if clamav_used else "Neon Engine"
        message = (
            f"Análise concluída ({engine_label}): {total} ficheiros analisados, "
            f"{threats_count} ameaça(s) detetada(s)."
        )

        return {
            "status": "completed",
            "scan_type": scan_type,
            "target": str(target_path),
            "scanned_files": total,
            "threats_found": threats_count,
            "threats": threats,
            "errors": errors,
            "clamav_used": clamav_used,
            "message": message,
        }

    def quick_scan(self) -> Dict[str, object]:
        user_home = Path(os.path.expanduser("~"))
        folders = [
            user_home / "Downloads",
            user_home / "Desktop",
            user_home / "Documents",
        ]
        existing = [p for p in folders if p.exists()]
        if not existing:
            return self.scan_target(str(user_home), scan_type="quick")

        all_threats: List[Dict[str, str]] = []
        all_errors: List[Dict[str, str]] = []
        total_files = 0
        clamav_used = False

        for folder in existing:
            res = self.scan_target(str(folder), scan_type="quick")
            total_files += int(res.get("scanned_files", 0))
            all_threats.extend(res.get("threats", []))  # type: ignore[arg-type]
            all_errors.extend(res.get("errors", []))    # type: ignore[arg-type]
            clamav_used = clamav_used or bool(res.get("clamav_used", False))

        return {
            "status": "completed",
            "scan_type": "quick",
            "target": ", ".join(str(p) for p in existing),
            "scanned_files": total_files,
            "threats_found": len(all_threats),
            "threats": all_threats,
            "errors": all_errors,
            "clamav_used": clamav_used,
            "message": (
                f"Análise Rápida concluída: {total_files} ficheiros analisados, "
                f"{len(all_threats)} ameaça(s) detetada(s)."
            ),
        }

    def full_scan(self) -> Dict[str, object]:
        root_target = "C:\\" if os.name == "nt" and os.path.exists("C:\\") else os.path.expanduser("~")
        return self.scan_target(root_target, scan_type="full")

    def custom_scan(self, path: str) -> Dict[str, object]:
        return self.scan_target(path, scan_type="custom")