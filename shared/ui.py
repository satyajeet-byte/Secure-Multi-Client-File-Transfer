import tkinter as tk
from tkinter import ttk
from tkinter.scrolledtext import ScrolledText
from datetime import datetime


def configure(root):
    root.configure(bg="#f3f5f8")
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("TFrame", background="#f3f5f8")
    style.configure("Card.TFrame", background="white")
    style.configure("TLabel", background="#f3f5f8", foreground="#1c2939", font=("Segoe UI", 10))
    style.configure("Title.TLabel", font=("Segoe UI", 21, "bold"))
    style.configure("Muted.TLabel", foreground="#546477", font=("Segoe UI", 9))
    style.configure("TButton", padding=(10, 6), font=("Segoe UI", 10))
    style.configure("Accent.TButton", background="#205d9b", foreground="white")
    style.map("Accent.TButton", background=[("disabled", "#a7b4c2"), ("active", "#174a7d")])
    style.configure("TEntry", padding=5)
    style.configure("TNotebook", background="#f3f5f8", borderwidth=0)
    style.configure("TNotebook.Tab", padding=(14, 7))
    style.configure("Treeview", rowheight=25, font=("Segoe UI", 10))
    style.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"))
    style.configure("TLabelframe", background="#f3f5f8")
    style.configure("TLabelframe.Label", background="#f3f5f8", foreground="#1c2939", font=("Segoe UI", 10, "bold"))


def log_widget(parent, height=6):
    widget = ScrolledText(parent, height=height, wrap="word", font=("Segoe UI", 10),
                          bg="white", fg="#1c2939", relief="flat", padx=9, pady=7, state="disabled")
    widget.tag_configure("error", foreground="#b42318")
    widget.tag_configure("transfer", foreground="#176b43")
    widget.tag_configure("time", foreground="#657589")
    return widget


def append(widget, message, kind="info"):
    widget.configure(state="normal")
    widget.insert("end", datetime.now().strftime("%H:%M:%S  "), "time")
    widget.insert("end", str(message) + "\n", kind)
    if int(widget.index("end-1c").split(".")[0]) > 1500:
        widget.delete("1.0", "200.0")
    widget.configure(state="disabled")
    widget.see("end")
