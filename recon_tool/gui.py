import sys
import os

# Ensure project root is in path before importing package modules
if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import threading
import asyncio
import logging
import queue
import json
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

# Import package modules
try:
    from recon_tool.main import ReconTool
    from recon_tool.config import Config
except ImportError:
    # Fallback for direct script execution
    from main import ReconTool
    from config import Config

# --- COLOR PALETTE (MANDATORY) ---
BG_PRIMARY = "#0A0A0A"
BG_SECONDARY = "#1A1A1A"
ACCENT_PRIMARY = "#BC13FE"
ACCENT_SECONDARY = "#9C6ADE"
TEXT_COLOR = "#E0E0E0"
SEPARATOR_COLOR = "#2A2A2A"

# --- TYPOGRAPHY SYSTEM ---
FONTS = {
    'header_main': ('Segoe UI', 18, 'bold'),
    'header_section': ('Segoe UI', 14, 'bold'),
    'body_large': ('Segoe UI', 11),
    'body_normal': ('Segoe UI', 10),
    'body_small': ('Segoe UI', 9),
    'monospace_large': ('Consolas', 11),
    'monospace_normal': ('Consolas', 10),
    'button': ('Segoe UI', 10, 'bold'),
}

class ToolTip:
    """Create a tooltip for a given widget"""
    def __init__(self, widget, text):
        self.widget = widget
        self.text = text
        self.tooltip_window = None
        self.widget.bind("<Enter>", self.show_tooltip)
        self.widget.bind("<Leave>", self.hide_tooltip)
    
    def show_tooltip(self, event=None):
        if self.tooltip_window or not self.text:
            return
        
        x = self.widget.winfo_rootx() + 25
        y = self.widget.winfo_rooty() + 25
        
        self.tooltip_window = tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(True)
        tw.wm_geometry(f"+{x}+{y}")
        
        label = tk.Label(tw, text=self.text, justify=tk.LEFT,
                        background="#2A2A2A", foreground=TEXT_COLOR,
                        relief=tk.SOLID, borderwidth=1,
                        font=FONTS['body_small'], padx=10, pady=5)
        label.pack()
    
    def hide_tooltip(self, event=None):
        if self.tooltip_window:
            self.tooltip_window.destroy()
        self.tooltip_window = None

class LogQueueHandler(logging.Handler):
    def __init__(self, log_queue):
        super().__init__()
        self.log_queue = log_queue
    def emit(self, record):
        msg = self.format(record)
        level = record.levelname
        self.log_queue.put((level, msg))

class ReconGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("🔍 Advanced OSINT Reconnaissance Tool v1.0")
        self.root.geometry("1200x850")
        self.root.minsize(1000, 700)
        self.root.configure(bg=BG_PRIMARY)
        
        self.last_report = None
        self.scan_count = 0
        
        # Set Window Icon
        try:
            icon_path = os.path.join(os.path.dirname(__file__), "icon.ico")
            if os.path.exists(icon_path):
                self.root.iconbitmap(icon_path)
        except Exception:
            pass

        self.style = ttk.Style()
        self.setup_styles()
        
        # Main Layout
        self.create_widgets()
        
        # Status Bar Enhancements
        self.status_bar = tk.Frame(root, bg=BG_SECONDARY, height=30)
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # API Detection for Status Bar
        vt_status = "VT: OK" if Config.VIRUSTOTAL_API_KEY else "VT: NO KEY"
        abuse_status = "AbuseIPDB: OK" if Config.ABUSEIPDB_API_KEY else "Abuse: NO KEY"
        
        self.status_info = tk.StringVar(value=f"Status: Idle | Scans: 0 | {vt_status} | {abuse_status}")
        self.status_label = tk.Label(self.status_bar, 
                                   textvariable=self.status_info,
                                   bg=BG_SECONDARY, 
                                   fg=TEXT_COLOR,
                                   font=FONTS['body_small'],
                                   padx=15)
        self.status_label.pack(side=tk.LEFT)

        # Queue for logging
        self.log_queue = queue.Queue()
        self.setup_logging()
        self.root.after(100, self.process_log_queue)

    def setup_styles(self):
        self.style.theme_use('clam')
        
        # Dark Notebook
        self.style.configure("TNotebook", background=BG_PRIMARY, borderwidth=0)
        self.style.configure("TNotebook.Tab", 
                            background=BG_SECONDARY, 
                            foreground=TEXT_COLOR, 
                            padding=[25, 12],
                            font=FONTS['body_large'])
        self.style.map("TNotebook.Tab", 
                      background=[("selected", ACCENT_PRIMARY), ("active", "#2A2A2A")], 
                      foreground=[("selected", "white"), ("active", "#FFFFFF")])
        
        # Frames
        self.style.configure("TFrame", background=BG_PRIMARY)
        self.style.configure("Secondary.TFrame", background=BG_SECONDARY)
        
        # Accent Button Styling
        self.style.configure("Accent.TButton", 
                            background=ACCENT_PRIMARY, 
                            foreground="white", 
                            font=FONTS['button'],
                            padding=[20, 10],
                            borderwidth=0,
                            relief=tk.FLAT)
        self.style.map("Accent.TButton", 
                      background=[("active", ACCENT_SECONDARY), 
                                ("pressed", "#8A00E0"), 
                                ("disabled", "#4A4A4A")],
                      foreground=[("disabled", "#888888")])
        
        # Secondary Button
        self.style.configure("Secondary.TButton", 
                            background=BG_SECONDARY, 
                            foreground=TEXT_COLOR, 
                            font=FONTS['body_small'],
                            padding=[10, 5])

        # Entry Fields
        self.style.configure("TEntry", fieldbackground=BG_SECONDARY, foreground=TEXT_COLOR, borderwidth=0)
        self.style.map("TEntry", 
                      fieldbackground=[("focus", "#252525")],
                      bordercolor=[("focus", ACCENT_PRIMARY)])

        # Treeview Enhancements
        self.style.configure("Custom.Treeview", 
                           background=BG_SECONDARY, 
                           foreground=TEXT_COLOR, 
                           fieldbackground=BG_SECONDARY, 
                           rowheight=35,  # Taller rows
                           borderwidth=0,
                           font=FONTS['body_normal'])
        
        self.style.configure("Custom.Treeview.Heading", 
                           background=BG_PRIMARY, 
                           foreground=ACCENT_PRIMARY, 
                           borderwidth=0,
                           relief=tk.FLAT,
                           font=FONTS['header_section'])
        
        self.style.map("Custom.Treeview", 
                      background=[('selected', ACCENT_PRIMARY)], 
                      foreground=[('selected', 'white')])

        # Improved Progressbar
        self.style.configure("Custom.Horizontal.TProgressbar",
                            troughcolor=BG_SECONDARY,
                            background=ACCENT_PRIMARY,
                            darkcolor=ACCENT_PRIMARY,
                            lightcolor=ACCENT_SECONDARY,
                            bordercolor=BG_SECONDARY,
                            thickness=20)

    def create_widgets(self):
        header_frame = tk.Frame(self.root, bg=BG_PRIMARY)
        header_frame.pack(fill=tk.X, pady=(15, 5))
        
        header = tk.Label(header_frame, text="ADVANCED RECONNAISSANCE SYSTEM", 
                         bg=BG_PRIMARY, fg=ACCENT_PRIMARY, font=FONTS['header_main'])
        header.pack()
        
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=15, pady=5)
        
        self.tab_scan = ttk.Frame(self.notebook)
        self.tab_dash = ttk.Frame(self.notebook)
        self.tab_results = ttk.Frame(self.notebook)
        
        self.notebook.add(self.tab_scan, text="  ⚡ EXECUTION  ")
        self.notebook.add(self.tab_dash, text="  📊 DASHBOARD  ")
        self.notebook.add(self.tab_results, text="  📂 DATA GRID  ")
        
        self.build_scan_tab()
        self.build_dash_tab()
        self.build_results_tab()

    def build_scan_tab(self):
        input_container = tk.Frame(self.tab_scan, bg=BG_PRIMARY, pady=25)
        input_container.pack(fill=tk.X)
        
        tk.Label(input_container, text="TARGET DOMAIN:", bg=BG_PRIMARY, 
                 fg=TEXT_COLOR, font=FONTS['body_large']).pack(side=tk.LEFT, padx=(30, 15))
        
        self.url_entry = ttk.Entry(input_container, font=FONTS['monospace_large'], width=50)
        self.url_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=10)
        self.add_placeholder(self.url_entry, "Enter domain (e.g., example.com)")
        ToolTip(self.url_entry, "Specify the target domain or full URL for investigation.")
        
        btn_frame = tk.Frame(input_container, bg="#1F1F1F", padx=2, pady=2)
        btn_frame.pack(side=tk.LEFT, padx=(5, 15))
        
        self.scan_btn = ttk.Button(btn_frame, text="INITIATE SCAN", 
                                  style="Accent.TButton", command=self.start_scan)
        self.scan_btn.pack()
        
        self.stop_btn = ttk.Button(input_container, text="🛑 STOP SCAN", 
                                  style="Secondary.TButton", command=self.stop_scan)
        self.stop_btn.pack(side=tk.LEFT, padx=5)
        self.stop_btn.state(['disabled']) # Initially disabled
        
        # Options Frame
        options_frame = tk.Frame(self.tab_scan, bg=BG_PRIMARY)
        options_frame.pack(fill=tk.X, padx=30, pady=(0, 20))
        
        tk.Label(options_frame, text="RECON MODE:", bg=BG_PRIMARY, 
                 fg=TEXT_COLOR, font=FONTS['body_small']).pack(side=tk.LEFT, padx=(0, 10))
        
        self.recon_mode = tk.StringVar(value="passive")
        
        self.rb_passive = tk.Radiobutton(options_frame, text="STANDARD PASSIVE SCAN", 
                                   variable=self.recon_mode, value="passive",
                                   bg=BG_PRIMARY, fg=ACCENT_PRIMARY,
                                   selectcolor=BG_SECONDARY, font=FONTS['body_small'],
                                   activebackground=BG_PRIMARY, activeforeground=ACCENT_SECONDARY)
        self.rb_passive.pack(side=tk.LEFT, padx=10)
        
        self.rb_active = tk.Radiobutton(options_frame, text="ACTIVE CONTINUOUS MONITORING", 
                                  variable=self.recon_mode, value="active",
                                  bg=BG_PRIMARY, fg=ACCENT_PRIMARY,
                                  selectcolor=BG_SECONDARY, font=FONTS['body_small'],
                                  activebackground=BG_PRIMARY, activeforeground=ACCENT_SECONDARY)
        self.rb_active.pack(side=tk.LEFT, padx=10)
        
        ToolTip(self.rb_passive, "Fast, stealthy OSINT gathering from public sources.")
        ToolTip(self.rb_active, "Continuous monitoring: Passive first, then persistent active probing (Ports/Dirs).")
        self.scan_btn.pack()
        btn_frame.pack(side=tk.LEFT, padx=30)
        ToolTip(self.scan_btn, "Launch parallel OSINT intelligence modules.")
        
        progress_container = tk.Frame(self.tab_scan, bg=BG_PRIMARY, padx=30)
        progress_container.pack(fill=tk.X, pady=10)
        
        self.progress_label = tk.Label(progress_container, text="System Ready", 
                                     bg=BG_PRIMARY, fg=TEXT_COLOR, font=FONTS['body_normal'])
        self.progress_label.pack(anchor=tk.W)
        
        self.progress = ttk.Progressbar(progress_container, mode='indeterminate', 
                                       style="Custom.Horizontal.TProgressbar")
        self.progress.pack(fill=tk.X, pady=(8, 0))
        
        self.create_separator(self.tab_scan)
        
        log_container = tk.Frame(self.tab_scan, bg=BG_PRIMARY, padx=30, pady=10)
        log_container.pack(fill=tk.BOTH, expand=True)
        
        log_header = tk.Frame(log_container, bg=BG_PRIMARY)
        log_header.pack(fill=tk.X, pady=(0, 8))
        
        tk.Label(log_header, text="📋 SCAN LOG OUTPUT", bg=BG_PRIMARY, 
                 fg=ACCENT_PRIMARY, font=FONTS['header_section']).pack(side=tk.LEFT)
        
        clear_btn = ttk.Button(log_header, text="Clear Log", 
                              command=self.clear_logs, style="Secondary.TButton")
        clear_btn.pack(side=tk.RIGHT)
        
        log_border = tk.Frame(log_container, bg=ACCENT_PRIMARY, padx=1, pady=1)
        log_border.pack(fill=tk.BOTH, expand=True)
        
        self.log_area = scrolledtext.ScrolledText(log_border, 
                                                 bg=BG_SECONDARY, 
                                                 fg=TEXT_COLOR, 
                                                 insertbackground=ACCENT_PRIMARY,
                                                 font=FONTS['monospace_large'],
                                                 borderwidth=0,
                                                 padx=15, pady=15,
                                                 wrap=tk.WORD,
                                                 state='disabled')
        self.log_area.pack(fill=tk.BOTH, expand=True)
        
        self.log_area.tag_config('INFO', foreground='#4CAF50')
        self.log_area.tag_config('WARNING', foreground='#FFC107')
        self.log_area.tag_config('ERROR', foreground='#F44336')
        self.log_area.tag_config('DEBUG', foreground='#2196F3')

    def build_dash_tab(self):
        self.dash_container = tk.Frame(self.tab_dash, bg=BG_PRIMARY)
        self.dash_container.pack(fill=tk.BOTH, expand=True)
        
        self.dash_msg = tk.Label(self.dash_container, text="📊 Run a scan to generate intelligence visualizations.", 
                                bg=BG_PRIMARY, fg="#666666", font=('Segoe UI', 13, 'italic'))
        self.dash_msg.place(relx=0.5, rely=0.5, anchor=tk.CENTER)

    def build_results_tab(self):
        header_frame = tk.Frame(self.tab_results, bg=BG_PRIMARY)
        header_frame.pack(fill=tk.X, padx=25, pady=20)
        
        tk.Label(header_frame, text="📂 INTELLIGENCE DATA GRID", 
                 bg=BG_PRIMARY, fg=ACCENT_PRIMARY, font=FONTS['header_section']).pack(side=tk.LEFT)
        
        btn_frame = tk.Frame(header_frame, bg=BG_PRIMARY)
        btn_frame.pack(side=tk.RIGHT)
        
        # Search Container inside button frame
        search_container = tk.Frame(btn_frame, bg=BG_PRIMARY)
        search_container.pack(side=tk.LEFT, padx=15)
        
        tk.Label(search_container, text="🔍", bg=BG_PRIMARY, fg=ACCENT_PRIMARY).pack(side=tk.LEFT)
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *args: self.filter_tree())
        self.search_entry = ttk.Entry(search_container, textvariable=self.search_var, width=25)
        self.search_entry.pack(side=tk.LEFT, padx=5)
        self.add_placeholder(self.search_entry, "Search data...")

        ttk.Button(btn_frame, text="Expand All", command=self.expand_all).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="Collapse All", command=self.collapse_all).pack(side=tk.LEFT, padx=5)
        
        self.export_btn = ttk.Button(btn_frame, text="📥 Export JSON", command=self.export_results)
        self.export_btn.pack(side=tk.LEFT, padx=5)
        ToolTip(self.export_btn, "Export current intelligence report to local storage.")
        
        tree_border = tk.Frame(self.tab_results, bg=ACCENT_PRIMARY, padx=1, pady=1)
        tree_border.pack(fill=tk.BOTH, expand=True, padx=25, pady=(0, 15))
        
        tree_inner = tk.Frame(tree_border, bg=BG_SECONDARY)
        tree_inner.pack(fill=tk.BOTH, expand=True)
        
        self.tree = ttk.Treeview(tree_inner, columns=("Value"), show="tree headings", style="Custom.Treeview")
        self.tree.heading("#0", text="🔍 PROPERTY")
        self.tree.heading("Value", text="📊 DATA CONTENT")
        self.tree.column("#0", width=450, minwidth=350)
        self.tree.column("Value", width=650, minwidth=400)
        
        self.tree.tag_configure('oddrow', background='#1A1A1A')
        self.tree.tag_configure('evenrow', background='#222222')
        
        vsb = ttk.Scrollbar(tree_inner, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(tree_inner, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        
        self.tree.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        
        tree_inner.grid_rowconfigure(0, weight=1)
        tree_inner.grid_columnconfigure(0, weight=1)

    def add_placeholder(self, entry, placeholder):
        entry.insert(0, placeholder)
        entry.config(foreground='#666666')
        
        def on_focus_in(event):
            if entry.get() == placeholder:
                entry.delete(0, tk.END)
                entry.config(foreground=TEXT_COLOR)
        
        def on_focus_out(event):
            if not entry.get():
                entry.insert(0, placeholder)
                entry.config(foreground='#666666')
        
        entry.bind('<FocusIn>', on_focus_in)
        entry.bind('<FocusOut>', on_focus_out)

    def create_separator(self, parent):
        tk.Frame(parent, height=2, bg=SEPARATOR_COLOR).pack(fill=tk.X, padx=30, pady=15)

    def update_dashboard(self, data):
        for widget in self.dash_container.winfo_children():
            widget.destroy()
            
        dash_header = tk.Frame(self.dash_container, bg=BG_PRIMARY)
        dash_header.pack(fill=tk.X, padx=30, pady=15)
        
        tk.Label(dash_header, text="📊 RECONNAISSANCE DASHBOARD", 
                 bg=BG_PRIMARY, fg=ACCENT_PRIMARY, font=FONTS['header_section']).pack(side=tk.LEFT)
            
        summary_frame = tk.Frame(self.dash_container, bg=BG_PRIMARY)
        summary_frame.pack(fill=tk.X, padx=30, pady=10)
        
        ips = len(data.get('ip_intel', {}).get('ips', []))
        subs = len(data.get('domain_intel', {}).get('subdomains', []))
        ports = len(data.get('security_intel', {}).get('ports', []))
        
        self.create_info_card(summary_frame, "NETWORK IPs", ips, "🌐")
        self.create_info_card(summary_frame, "SUBDOMAINS", subs, "🔗")
        self.create_info_card(summary_frame, "OPEN PORTS", ports, "🔓")
        
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 6), facecolor=BG_PRIMARY)
        
        cats = ['IPs', 'Subs', 'CT Logs', 'Ports']
        vals = [ips, subs, data.get('domain_intel', {}).get('ct_logs', {}).get('count', 0), ports]
        bars = ax1.bar(cats, vals, color=ACCENT_PRIMARY, edgecolor='white', linewidth=1.2)
        ax1.set_title("DISCOVERY OVERVIEW", color=TEXT_COLOR, fontsize=13, fontweight='bold', pad=15)
        ax1.set_facecolor(BG_SECONDARY)
        ax1.tick_params(colors=TEXT_COLOR, labelsize=10)
        ax1.spines['top'].set_visible(False)
        ax1.spines['right'].set_visible(False)
        ax1.grid(axis='y', alpha=0.15, linestyle='--', color='#444444')
        
        for bar in bars:
            height = bar.get_height()
            ax1.text(bar.get_x() + bar.get_width()/2., height, f'{int(height)}', 
                    ha='center', va='bottom', color=TEXT_COLOR, fontsize=10, fontweight='bold')

        sec_labs = ['Ports', 'SSL Health', 'WAF Protection']
        ssl_stat = 1 if 'error' not in data.get('security_intel', {}).get('ssl', {}) else 0
        waf_found = 1 if data.get('security_intel', {}).get('waf') else 0
        sec_vals = [ports if ports > 0 else 0.1, ssl_stat + 0.1, waf_found + 0.1]
        
        wedges, texts, autotexts = ax2.pie(sec_vals, labels=sec_labs, 
                colors=[ACCENT_PRIMARY, ACCENT_SECONDARY, '#4CAF50'], 
                autopct='%1.0f%%', textprops={'color': TEXT_COLOR, 'fontsize': 10}, 
                startangle=90, explode=(0.06, 0.06, 0.06))
        
        for autotext in autotexts:
            autotext.set_fontweight('bold')
        ax2.set_title("SECURITY STATUS", color=TEXT_COLOR, fontsize=13, fontweight='bold', pad=15)
        
        plt.tight_layout()
        canvas = FigureCanvasTkAgg(fig, master=self.dash_container)
        canvas.draw()
        canvas.get_tk_widget().pack(fill=tk.BOTH, expand=True, padx=30, pady=15)

    def create_info_card(self, parent, title, value, icon):
        card = tk.Frame(parent, bg=BG_SECONDARY, padx=20, pady=20)
        card.pack(side=tk.LEFT, padx=8, expand=True, fill=tk.BOTH)
        
        tk.Label(card, text=icon, bg=BG_SECONDARY, fg=ACCENT_PRIMARY, font=('Segoe UI', 26)).pack()
        tk.Label(card, text=str(value), bg=BG_SECONDARY, fg=TEXT_COLOR, font=('Segoe UI', 22, 'bold')).pack()
        tk.Label(card, text=title, bg=BG_SECONDARY, fg='#999999', font=FONTS['body_small']).pack()

    def expand_all(self):
        def _expand(item):
            self.tree.item(item, open=True)
            for child in self.tree.get_children(item):
                _expand(child)
        for item in self.tree.get_children():
            _expand(item)

    def collapse_all(self):
        for item in self.tree.get_children():
            self.tree.item(item, open=False)

    def export_results(self):
        if not self.last_report:
            messagebox.showwarning("Export Void", "No intelligence data available to export.")
            return
            
        filename = filedialog.asksaveasfilename(
            defaultextension=".json", 
            filetypes=[("JSON intelligence report", "*.json"), ("All files", "*.*")]
        )
        if filename:
            try:
                with open(filename, 'w') as f:
                    json.dump(self.last_report, f, indent=4)
                messagebox.showinfo("Export Successful", f"Intelligence report saved to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Export Failed", f"Critical Exception: {str(e)}")

    def setup_logging(self):
        handler = LogQueueHandler(self.log_queue)
        formatter = logging.Formatter('%(asctime)s [%(levelname)s] %(message)s')
        handler.setFormatter(formatter)
        logger = logging.getLogger('recon_tool')
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)

    def process_log_queue(self):
        while not self.log_queue.empty():
            level, msg = self.log_queue.get()
            self.log_area.config(state='normal')
            self.log_area.insert(tk.END, msg + "\n", level)
            self.log_area.see(tk.END)
            self.log_area.config(state='disabled')
        self.root.after(100, self.process_log_queue)

    def start_scan(self):
        target = self.url_entry.get().strip()
        if not target or target == "Enter domain (e.g., example.com)":
            messagebox.showwarning("Input Error", "Please enter a target domain.")
            return

        self.stop_event = threading.Event()
        self.active_mode = (self.recon_mode.get() == "active")
        
        self.scan_btn.state(['disabled'])
        self.stop_btn.state(['disabled']) # Always disabled during passive start
        self.rb_passive.config(state=tk.DISABLED)
        self.rb_active.config(state=tk.DISABLED)
        
        self.status_info.set(f"Initializing {'Active Continuous' if self.active_mode else 'Standard Passive'} Recon: {target}...")
        self.progress.start(10)
        
        thread = threading.Thread(target=self.run_recon, args=(target, self.active_mode, self.stop_event))
        thread.daemon = True
        thread.start()

    def stop_scan(self):
        if hasattr(self, 'stop_event'):
            self.stop_event.set()
            self.status_info.set("Scan termination requested...")
            self.stop_btn.state(['disabled'])

    def run_recon(self, target, active_mode, stop_event):
        try:
            from recon_tool.utils.api_manager import APIManager
            from recon_tool.main import ReconTool
            
            api_manager = APIManager()
            tool = ReconTool(target, api_manager, active_mode=active_mode, stop_event=stop_event)
            
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            
            # Bridge for engine to signal background monitoring start
            def signal_active_start():
                self.root.after(0, lambda: self.stop_btn.state(['!disabled']))

            # Run scan
            # Note: tool.run() will now only return after monitoring is stopped if active_mode is True
            results = loop.run_until_complete(tool.run(on_active_start=signal_active_start))
            
            # If we reach here, either the passive scan finished or monitoring was stopped
            if stop_event.is_set():
                self.root.after(0, lambda: self.finish_scan(results if results else None, "Scan Stopped by User"))
                return
                
            self.last_report = results
            self.root.after(0, lambda: self.finish_scan(results))
            
        except Exception as e:
            logger.error(f"Scan thread error: {repr(e)}")
            self.root.after(0, lambda: self.finish_scan(None, str(e)))

    def finish_scan(self, results, error=None):
        self.progress.stop()
        self.scan_btn.state(['!disabled'])
        self.stop_btn.state(['disabled'])
        self.rb_passive.config(state=tk.NORMAL)
        self.rb_active.config(state=tk.NORMAL)
        self.progress_label.config(text="Operation Complete")
        
        if error:
            self.status_info.set(f"Status: SCAN FAILED | Scans: {self.scan_count}")
            messagebox.showerror("CRITICAL SYSTEM ERROR", f"Execution Aborted: {error}")
        else:
            self.last_report = results
            self.scan_count += 1
            vt_status = "VT: OK" if Config.VIRUSTOTAL_API_KEY else "VT: NO KEY"
            abuse_status = "AbuseIPDB: OK" if Config.ABUSEIPDB_API_KEY else "Abuse: NO KEY"
            self.status_info.set(f"Status: Complete | Scans: {self.scan_count} | {vt_status} | {abuse_status}")
            
            self.populate_tree(results)
            self.update_dashboard(results)
            self.notebook.select(self.tab_dash)
            messagebox.showinfo("RECON SUMMARY", "Automated intelligence gathered successfully. Review dashboard for visual analytics.")

    def filter_tree(self):
        query = self.search_var.get().lower()
        if query == "search data..." or not query:
            if self.last_report:
                self.populate_tree(self.last_report)
            return

        def _get_matches(data, q):
            if isinstance(data, dict):
                filtered = {}
                for k, v in data.items():
                    if q in k.lower():
                        filtered[k] = v
                    else:
                        matches = _get_matches(v, q)
                        if matches:
                            filtered[k] = matches
                return filtered
            elif isinstance(data, list):
                filtered = []
                for item in data:
                    if isinstance(item, (dict, list)):
                        matches = _get_matches(item, q)
                        if matches:
                            filtered.append(matches)
                    elif q in str(item).lower():
                        filtered.append(item)
                return filtered if filtered else None
            elif q in str(data).lower():
                return data
            return None

        if self.last_report:
            filtered_data = _get_matches(self.last_report, query)
            self.tree.delete(*self.tree.get_children())
            if filtered_data:
                self.populate_tree(filtered_data)
            else:
                self.tree.insert("", "end", text="NO MATCHES FOUND", values=("Try a different query",))

    def populate_tree(self, data, parent=""):
        if parent == "":
            self.tree.delete(*self.tree.get_children())
            
        if isinstance(data, dict):
            idx = 0
            for key, value in data.items():
                tag = 'oddrow' if idx % 2 == 0 else 'evenrow'
                if isinstance(value, (dict, list)):
                    node = self.tree.insert(parent, "end", text=key.upper(), open=False, tags=(tag,))
                    self.populate_tree(value, node)
                else:
                    self.tree.insert(parent, "end", text=key.upper(), values=(str(value),), tags=(tag,))
                idx += 1
        elif isinstance(data, list):
            for i, item in enumerate(data):
                tag = 'oddrow' if i % 2 == 0 else 'evenrow'
                text = f"ENTRY [{i}]"
                if isinstance(item, (dict, list)):
                    node = self.tree.insert(parent, "end", text=text, open=False, tags=(tag,))
                    self.populate_tree(item, node)
                else:
                    self.tree.insert(parent, "end", text=text, values=(str(item),), tags=(tag,))

    def clear_logs(self):
        self.log_area.config(state='normal')
        self.log_area.delete(1.0, tk.END)
        self.log_area.config(state='disabled')

if __name__ == "__main__":
    root = tk.Tk()
    app = ReconGUI(root)
    root.mainloop()
