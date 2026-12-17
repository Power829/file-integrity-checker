"""Creates the small text files that live in test_folder."""

from pathlib import Path

SAMPLES = {
    "config.txt": "theme=light\nrefresh_seconds=30\nowner=demo-user\n",
    "log_sample.txt": "2026-01-12 09:00:00 INFO Application started\n"
                      "2026-01-12 09:01:15 INFO Health check passed\n",
    "notes.txt": "Integrity means checking that saved data has not changed.\n"
                 "This folder contains harmless sample text for local practice.\n",
    "poem.txt": "Small bytes travel through the stream,\n"
                "A hash records their changing gleam.\n",
    "readme_sample.txt": "Sample file for the file integrity project.\n"
                         "Edit one character, then compare its new hash.\n",
    "todo.txt": "[ ] Read about SHA-256\n[x] Create sample files\n[ ] Run the demo\n",
}

folder = Path(__file__).parent / "test_folder"
folder.mkdir(exist_ok=True)
for name, text in SAMPLES.items():
    (folder / name).write_text(text, encoding="utf-8")
print(f"Created {len(SAMPLES)} files in {folder}")
