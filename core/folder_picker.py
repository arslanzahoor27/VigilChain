
import tkinter as tk

from tkinter import filedialog


def select_folder() -> str | None:
    root = tk.Tk()
    root.withdraw()

    try:
        root.attributes("-topmost", True)
        root.update()

        selected_folder = filedialog.askdirectory(
            parent=root,
            title="Select a Folder to Protect",
            mustexist=True
        )

        if not selected_folder:
            return None

        return selected_folder

    finally:
        root.destroy()
