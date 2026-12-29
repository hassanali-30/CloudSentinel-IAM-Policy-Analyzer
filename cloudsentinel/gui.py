"""VibeSecOps-style desktop interface for CloudSentinel."""
import json, tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
from .analyzer import analyze_policy
from .reports import render_text

BG="#111827"; PANEL="#1f2937"; ACCENT="#22d3c5"; TEXT="#f8fafc"; MUTED="#9ca3af"

def main():
    root=tk.Tk(); root.title("CloudSentinel | Security review"); root.geometry("900x620"); root.configure(bg=BG)
    tk.Label(root,text="CloudSentinel",font=("Segoe UI",22,"bold"),fg=TEXT,bg=BG).pack(anchor="w",padx=24,pady=(22,2))
    tk.Label(root,text="AWS IAM policy analysis",font=("Segoe UI",11),fg=MUTED,bg=BG).pack(anchor="w",padx=25)
    bar=tk.Frame(root,bg=BG); bar.pack(fill="x",padx=24,pady=18); path=tk.StringVar()
    tk.Entry(bar,textvariable=path,bg=PANEL,fg=TEXT,insertbackground=TEXT,relief="flat").pack(side="left",fill="x",expand=True,ipady=9)
    def choose():
        value=filedialog.askopenfilename(filetypes=[("JSON files","*.json"),("All files","*.*")])
        if value:path.set(value)
    tk.Button(bar,text="Choose IAM policy",command=choose,bg=ACCENT,fg="#062b2b",relief="flat",font=("Segoe UI",10,"bold")).pack(side="left",padx=(10,0),ipady=7)
    output=scrolledtext.ScrolledText(root,bg=PANEL,fg=TEXT,insertbackground=TEXT,relief="flat",font=("Consolas",10))
    output.pack(fill="both",expand=True,padx=24,pady=(0,24))
    def run():
        try:
            with open(path.get(),encoding="utf-8") as handle: policy=json.load(handle)
            output.delete("1.0","end"); output.insert("end",render_text(analyze_policy(policy)))
        except Exception as exc: messagebox.showerror("Analysis failed",str(exc))
    tk.Button(root,text="Analyze policy",command=run,bg=ACCENT,fg="#062b2b",relief="flat",font=("Segoe UI",11,"bold")).pack(pady=(0,18),ipadx=14,ipady=8)
    root.mainloop()
if __name__=="__main__": main()
