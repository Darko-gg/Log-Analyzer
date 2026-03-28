from pathlib import Path


def read_log_file(file_path: str) -> list[str]:
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")
    
    if path.suffix.lower() not in [".log", ".txt"]:
        raise ValueError("Unsupported file type. Please use a .log or .txt file.")
    
    with path.open("r", encoding="utf-8", errors="ignore") as file:
        lines = [line.strip() for line in file if line.strip()]

    return lines