
import customtkinter as ctk
from tkinter import filedialog, messagebox

from analyzer.password_analyzer import analyze_password
from analyzer.password_generator import generate_password
from analyzer.batch_analyzer import (
    load_passwords,
    analyze_passwords,
    generate_statistics
)
from analyzer.report_generator import export_to_csv
from analyzer.text_report_generator import export_to_txt


class PasswordAnalyzerGUI(ctk.CTk):

    def __init__(self):
        super().__init__()

        self.title("Password Security Analyzer")
        self.geometry("1000x950")
        self.minsize(850, 750)

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.current_weaknesses = []

        self.strength_colors = {
            "Weak": "#e74c3c",
            "Moderate": "#f39c12",
            "Strong": "#2ecc71"
        }

        # Hlavní nadpis
        self.title_label = ctk.CTkLabel(
            self,
            text="PASSWORD SECURITY ANALYZER",
            font=("Arial", 26, "bold")
        )
        self.title_label.pack(pady=(15, 5))

        self.subtitle_label = ctk.CTkLabel(
            self,
            text="Analyze the strength and security of your passwords",
            font=("Arial", 14)
        )
        self.subtitle_label.pack(pady=(0, 10))

        # Hlavní rozložení: navigace vlevo a obsah stránek vpravo
        self.content_container = ctk.CTkFrame(self, fg_color="transparent")
        self.content_container.pack(fill="both", expand=True, padx=18, pady=10)

        self.navigation_frame = ctk.CTkFrame(
            self.content_container,
            width=190,
            corner_radius=12
        )
        self.navigation_frame.pack(side="left", fill="y", padx=(0, 12))
        self.navigation_frame.pack_propagate(False)

        nav_title = ctk.CTkLabel(
            self.navigation_frame,
            text="MENU",
            font=("Arial", 15, "bold")
        )
        nav_title.pack(pady=(22, 18))

        self.page_container = ctk.CTkFrame(
            self.content_container,
            fg_color="transparent"
        )
        self.page_container.pack(side="left", fill="both", expand=True)

        self.analysis_page = ctk.CTkFrame(
            self.page_container,
            fg_color="transparent"
        )
        self.generator_page = ctk.CTkFrame(
            self.page_container,
            fg_color="transparent"
        )
        self.batch_page = ctk.CTkFrame(
            self.page_container,
            fg_color="transparent"
        )

        self.navigation_buttons = {}
        for page_key, page_title in (
            ("analysis", "Analysis"),
            ("generator", "Generator"),
            ("batch", "Batch Analysis")
        ):
            button = ctk.CTkButton(
                self.navigation_frame,
                text=page_title,
                height=42,
                anchor="w",
                command=lambda key=page_key: self.show_page(key)
            )
            button.pack(fill="x", padx=12, pady=6)
            self.navigation_buttons[page_key] = button

        # Posuvný obsah hlavní stránky Analysis
        self.main_scroll = ctk.CTkScrollableFrame(
            self.analysis_page,
            orientation="vertical"
        )
        self.main_scroll.pack(fill="both", expand=True, padx=8, pady=8)
        self.main_frame = self.main_scroll

        self.section_label = ctk.CTkLabel(
                self.main_frame,
                text="Password Analysis",
                font=("Arial", 22, "bold")
            )
        self.section_label.pack(pady=(12, 8))

        # Vstupní pole
        self.password_entry = ctk.CTkEntry(
            self.main_frame,
            width=450,
            height=40,
            placeholder_text="Enter your password...",
            show="*"
        )
        self.password_entry.pack(pady=6)

        self.password_entry.bind(
            "<Return>",
            lambda event: self.analyze()
        )

        # Zobrazení hesla
        self.show_password = ctk.BooleanVar(value=False)

        self.show_checkbox = ctk.CTkCheckBox(
            self.main_frame,
            text="Show password",
            variable=self.show_password,
            command=self.toggle_password
        )
        self.show_checkbox.pack(pady=4)

        # Tlačítko analýzy
        self.analyze_button = ctk.CTkButton(
            self.main_frame,
            text="Analyze Password",
            width=200,
            height=38,
            command=self.analyze
        )
        self.analyze_button.pack(pady=8)

        # Výsledkový panel
        self.result_frame = ctk.CTkFrame(self.main_frame)
        self.result_frame.pack(
            fill="both",
            expand=True,
            padx=20,
            pady=8
        )

        self.result_title = ctk.CTkLabel(
            self.result_frame,
            text="Analysis Results",
            font=("Arial", 20, "bold")
        )
        self.result_title.pack(pady=(10, 5))

        # Síla hesla
        self.strength_label = ctk.CTkLabel(
            self.result_frame,
            text="Enter a password to begin",
            font=("Arial", 18, "bold")
        )
        self.strength_label.pack(pady=3)

        # Skóre
        self.score_label = ctk.CTkLabel(
            self.result_frame,
            text="Score: - / 6",
            font=("Arial", 14)
        )
        self.score_label.pack(pady=3)

        self.score_bar = ctk.CTkProgressBar(
            self.result_frame,
            width=400,
            height=14
        )
        self.score_bar.pack(pady=6)
        self.score_bar.set(0)

        # --------------------------------------------------
        # NOVÁ VIZUALIZACE: BODOVACÍ KRITÉRIA
        # --------------------------------------------------

        self.criteria_title = ctk.CTkLabel(
            self.result_frame,
            text="Password Score Breakdown",
            font=("Arial", 17, "bold")
        )
        self.criteria_title.pack(pady=(10, 5))

        self.criteria_frame = ctk.CTkFrame(
            self.result_frame,
            fg_color="transparent"
        )
        self.criteria_frame.pack(
            fill="x",
            padx=25,
            pady=3
        )

        self.criteria_frame.grid_columnconfigure(
            (0, 1, 2),
            weight=1
        )

        self.criteria_labels = {}

        criteria = [
            ("length_8", "Length ≥ 8"),
            ("length_12", "Length ≥ 12"),
            ("lowercase", "Lowercase letters"),
            ("uppercase", "Uppercase letters"),
            ("digit", "Digits"),
            ("special", "Special characters")
        ]

        for index, (key, title) in enumerate(criteria):

            row = index // 3
            column = index % 3

            criterion_label = ctk.CTkLabel(
                self.criteria_frame,
                text=f"{title}: -",
                font=("Arial", 12),
                fg_color="#343638",
                corner_radius=8,
                height=35
            )

            criterion_label.grid(
                row=row,
                column=column,
                padx=4,
                pady=4,
                sticky="ew"
            )

            self.criteria_labels[key] = criterion_label

        # --------------------------------------------------
        # NOVÁ VIZUALIZACE: ENTROPIE
        # --------------------------------------------------

        self.entropy_frame = ctk.CTkFrame(
            self.result_frame
        )
        self.entropy_frame.pack(
            fill="x",
            padx=25,
            pady=(8, 5)
        )

        self.entropy_title = ctk.CTkLabel(
            self.entropy_frame,
            text="Password Entropy",
            font=("Arial", 16, "bold")
        )
        self.entropy_title.pack(pady=(7, 2))

        self.entropy_label = ctk.CTkLabel(
            self.entropy_frame,
            text="Entropy: - bits",
            font=("Arial", 14)
        )
        self.entropy_label.pack(pady=3)

        self.entropy_bar = ctk.CTkProgressBar(
            self.entropy_frame,
            width=400,
            height=12,
            progress_color="#3498db"
        )
        self.entropy_bar.pack(pady=5)
        self.entropy_bar.set(0)

        self.entropy_scale_label = ctk.CTkLabel(
            self.entropy_frame,
            text="Visual scale: 0–100 bits",
            font=("Arial", 10),
            text_color="gray"
        )
        self.entropy_scale_label.pack(pady=(0, 7))

        # Podrobnosti analýzy
        self.details_text = ctk.CTkTextbox(
            self.result_frame,
            width=650,
            height=125,
            font=("Arial", 12)
        )
        self.details_text.pack(
            fill="x",
            padx=20,
            pady=7
        )
        self.details_text.configure(state="disabled")

        # Slabiny a doporučení
        self.weakness_title = ctk.CTkLabel(
            self.result_frame,
            text="Weaknesses & Recommendations",
            font=("Arial", 18, "bold")
        )
        self.weakness_title.pack(pady=(8, 5))

        self.weakness_frame = ctk.CTkScrollableFrame(
            self.result_frame,
            height=130,
            width=650
        )
        self.weakness_frame.pack(
            fill="both",
            expand=True,
            padx=20,
            pady=(3, 10)
        )

        self.show_initial_message()


                # --------------------------------------------------
        # PASSWORD GENERATOR
        # --------------------------------------------------

        self.generator_frame = ctk.CTkFrame(self.generator_page)
        self.generator_frame.pack(
            fill="x",
            padx=20,
            pady=15
        )

        self.generator_title = ctk.CTkLabel(
            self.generator_frame,
            text="Password Generator",
            font=("Arial", 20, "bold")
        )
        self.generator_title.pack(pady=(15, 5))

        self.generator_description = ctk.CTkLabel(
            self.generator_frame,
            text="Generate a secure random password",
            font=("Arial", 12)
        )
        self.generator_description.pack(pady=3)

        # Délka hesla
        self.length_label = ctk.CTkLabel(
            self.generator_frame,
            text="Password length:"
        )
        self.length_label.pack(pady=(10, 3))

        self.length_entry = ctk.CTkEntry(
            self.generator_frame,
            width=120,
            justify="center"
        )
        self.length_entry.insert(0, "24")
        self.length_entry.pack(pady=3)

        # Výběr znakových skupin
        self.generator_options_frame = ctk.CTkFrame(
            self.generator_frame,
            fg_color="transparent"
        )
        self.generator_options_frame.pack(pady=10)

        self.use_lowercase = ctk.BooleanVar(value=True)
        self.use_uppercase = ctk.BooleanVar(value=True)
        self.use_digits = ctk.BooleanVar(value=True)
        self.use_special = ctk.BooleanVar(value=True)

        self.lowercase_checkbox = ctk.CTkCheckBox(
            self.generator_options_frame,
            text="Lowercase",
            variable=self.use_lowercase
        )
        self.lowercase_checkbox.grid(
            row=0, column=0, padx=10, pady=5
        )

        self.uppercase_checkbox = ctk.CTkCheckBox(
            self.generator_options_frame,
            text="Uppercase",
            variable=self.use_uppercase
        )
        self.uppercase_checkbox.grid(
            row=0, column=1, padx=10, pady=5
        )

        self.digits_checkbox = ctk.CTkCheckBox(
            self.generator_options_frame,
            text="Digits",
            variable=self.use_digits
        )
        self.digits_checkbox.grid(
            row=1, column=0, padx=10, pady=5
        )

        self.special_checkbox = ctk.CTkCheckBox(
            self.generator_options_frame,
            text="Special characters",
            variable=self.use_special
        )
        self.special_checkbox.grid(
            row=1, column=1, padx=10, pady=5
        )

        # Tlačítko generování
        self.generate_button = ctk.CTkButton(
            self.generator_frame,
            text="Generate Password",
            width=200,
            height=40,
            command=self.generate_password_gui
        )
        self.generate_button.pack(pady=10)

        # Výstup vygenerovaného hesla
        self.generated_password_entry = ctk.CTkEntry(
            self.generator_frame,
            width=450,
            height=40,
            justify="center"
        )
        self.generated_password_entry.pack(pady=8)

        self.generated_password_entry.configure(
            state="readonly"
        )

        # Zpráva generátoru
        self.generator_status = ctk.CTkLabel(
            self.generator_frame,
            text="Generated password will appear here.",
            font=("Arial", 11),
            text_color="gray"
        )
        self.generator_status.pack(pady=3)

        # Tlačítka pro práci s heslem
        self.generator_buttons_frame = ctk.CTkFrame(
            self.generator_frame,
            fg_color="transparent"
        )
        self.generator_buttons_frame.pack(pady=(5, 15))

        self.copy_button = ctk.CTkButton(
            self.generator_buttons_frame,
            text="Copy Password",
            width=150,
            command=self.copy_generated_password
        )
        self.copy_button.grid(
            row=0, column=0, padx=5
        )

        self.analyze_generated_button = ctk.CTkButton(
            self.generator_buttons_frame,
            text="Analyze Password",
            width=150,
            command=self.analyze_generated_password
        )
        self.analyze_generated_button.grid(
            row=0, column=1, padx=5
        )

        # --------------------------------------------------
        # BATCH ANALYSIS PAGE
        # --------------------------------------------------

        self.batch_content = ctk.CTkScrollableFrame(
            self.batch_page,
            orientation="vertical"
        )
        self.batch_content.pack(fill="both", expand=True, padx=8, pady=8)

        ctk.CTkLabel(
            self.batch_content,
            text="Batch Password Analysis",
            font=("Arial", 22, "bold")
        ).pack(pady=(15, 5))

        ctk.CTkLabel(
            self.batch_content,
            text="Select a TXT file containing passwords, one password per line.",
            font=("Arial", 12),
            text_color="gray"
        ).pack(pady=(0, 12))

        self.batch_select_button = ctk.CTkButton(
            self.batch_content,
            text="Select Password File",
            width=220,
            height=40,
            command=self.select_batch_file
        )
        self.batch_select_button.pack(pady=8)

        self.batch_file_label = ctk.CTkLabel(
            self.batch_content,
            text="No file selected",
            font=("Arial", 11),
            text_color="gray",
            wraplength=650
        )
        self.batch_file_label.pack(pady=5)

        self.batch_status_label = ctk.CTkLabel(
            self.batch_content,
            text="Select a file to start batch analysis.",
            font=("Arial", 12)
        )
        self.batch_status_label.pack(pady=8)

        self.batch_stats_frame = ctk.CTkFrame(self.batch_content)
        self.batch_stats_frame.pack(fill="x", padx=15, pady=10)

        self.batch_total_label = ctk.CTkLabel(
            self.batch_stats_frame, text="Total: -", font=("Arial", 14, "bold")
        )
        self.batch_total_label.grid(row=0, column=0, padx=12, pady=12)

        self.batch_weak_label = ctk.CTkLabel(
            self.batch_stats_frame, text="Weak: -", font=("Arial", 14, "bold"),
            text_color="#e74c3c"
        )
        self.batch_weak_label.grid(row=0, column=1, padx=12, pady=12)

        self.batch_moderate_label = ctk.CTkLabel(
            self.batch_stats_frame, text="Moderate: -", font=("Arial", 14, "bold"),
            text_color="#f39c12"
        )
        self.batch_moderate_label.grid(row=0, column=2, padx=12, pady=12)

        self.batch_strong_label = ctk.CTkLabel(
            self.batch_stats_frame, text="Strong: -", font=("Arial", 14, "bold"),
            text_color="#2ecc71"
        )
        self.batch_strong_label.grid(row=0, column=3, padx=12, pady=12)

        ctk.CTkLabel(
            self.batch_content,
            text="Password Strength Distribution",
            font=("Arial", 17, "bold")
        ).pack(pady=(12, 5))

        self.batch_chart_frame = ctk.CTkFrame(self.batch_content)
        self.batch_chart_frame.pack(fill="x", padx=15, pady=8)

        self.batch_chart_bars = {}
        for row, (key, label, color) in enumerate((
            ("weak", "Weak", "#e74c3c"),
            ("moderate", "Moderate", "#f39c12"),
            ("strong", "Strong", "#2ecc71")
        )):
            ctk.CTkLabel(
                self.batch_chart_frame, text=label, width=90, anchor="w"
            ).grid(row=row, column=0, padx=10, pady=8)

            bar = ctk.CTkProgressBar(
                self.batch_chart_frame,
                height=14,
                progress_color=color
            )
            bar.grid(row=row, column=1, sticky="ew", padx=10, pady=8)
            bar.set(0)
            self.batch_chart_bars[key] = bar

            value_label = ctk.CTkLabel(
                self.batch_chart_frame, text="0%", width=55
            )
            value_label.grid(row=row, column=2, padx=10, pady=8)
            self.batch_chart_bars[f"{key}_label"] = value_label

        self.batch_chart_frame.grid_columnconfigure(1, weight=1)

        self.batch_average_label = ctk.CTkLabel(
            self.batch_content,
            text="Average score: - / 6",
            font=("Arial", 13)
        )
        self.batch_average_label.pack(pady=5)

        ctk.CTkLabel(
            self.batch_content,
            text="Individual Results",
            font=("Arial", 17, "bold")
        ).pack(pady=(12, 5))

        self.batch_results_text = ctk.CTkTextbox(
            self.batch_content,
            height=220,
            font=("Consolas", 12)
        )
        self.batch_results_text.pack(fill="both", expand=True, padx=15, pady=8)
        self.batch_results_text.configure(state="disabled")

        self.batch_export_frame = ctk.CTkFrame(
            self.batch_content, fg_color="transparent"
        )
        self.batch_export_frame.pack(pady=(5, 18))

        self.batch_csv_button = ctk.CTkButton(
            self.batch_export_frame,
            text="Export CSV",
            width=150,
            command=self.export_batch_csv,
            state="disabled"
        )
        self.batch_csv_button.grid(row=0, column=0, padx=6)

        self.batch_txt_button = ctk.CTkButton(
            self.batch_export_frame,
            text="Export TXT",
            width=150,
            command=self.export_batch_txt,
            state="disabled"
        )
        self.batch_txt_button.grid(row=0, column=1, padx=6)

        self.batch_results = []

        self.show_page("analysis")

    # --------------------------------------------------
    # Navigace mezi stránkami
    # --------------------------------------------------

    def show_page(self, page_name):
        pages = {
            "analysis": self.analysis_page,
            "generator": self.generator_page,
            "batch": self.batch_page
        }

        for page in pages.values():
            page.pack_forget()

        pages[page_name].pack(fill="both", expand=True)

        for key, button in self.navigation_buttons.items():
            if key == page_name:
                button.configure(
                    fg_color="#1f6aa5",
                    hover_color="#144870"
                )
            else:
                button.configure(
                    fg_color=("gray75", "gray25"),
                    hover_color=("gray65", "gray35")
                )

    # --------------------------------------------------
    # Výběr souboru a hromadná analýza
    # --------------------------------------------------

    def select_batch_file(self):
        filename = filedialog.askopenfilename(
            title="Select password file",
            filetypes=[
                ("Text files", "*.txt"),
                ("All files", "*.*")
            ]
        )

        if not filename:
            return

        self.batch_file_label.configure(
            text=filename,
            text_color=("gray20", "gray80")
        )

        try:
            passwords = load_passwords(filename)
            if not passwords:
                raise ValueError("The selected file does not contain any passwords.")

            self.batch_results = analyze_passwords(passwords)
            stats = generate_statistics(self.batch_results)
            self.update_batch_results(stats)

            self.batch_status_label.configure(
                text=f"Analysis completed: {stats['total']} passwords analyzed.",
                text_color="#2ecc71"
            )
            self.batch_csv_button.configure(state="normal")
            self.batch_txt_button.configure(state="normal")

        except Exception as error:
            self.batch_results = []
            self.reset_batch_results()
            self.batch_status_label.configure(
                text=f"Batch analysis error: {error}",
                text_color="#e74c3c"
            )
            self.batch_csv_button.configure(state="disabled")
            self.batch_txt_button.configure(state="disabled")

    def update_batch_results(self, stats):
        total = stats["total"]

        self.batch_total_label.configure(text=f"Total: {total}")
        self.batch_weak_label.configure(text=f"Weak: {stats['weak']}")
        self.batch_moderate_label.configure(text=f"Moderate: {stats['moderate']}")
        self.batch_strong_label.configure(text=f"Strong: {stats['strong']}")
        self.batch_average_label.configure(
            text=f"Average score: {stats['average_score']:.2f} / 6"
        )

        for key in ("weak", "moderate", "strong"):
            count = stats[key]
            percentage = count / total if total else 0
            self.batch_chart_bars[key].set(percentage)
            self.batch_chart_bars[f"{key}_label"].configure(
                text=f"{percentage * 100:.1f}%"
            )

        lines = [
            f"{'No.':<6}{'Length':<12}{'Score':<12}{'Strength'}",
            "-" * 48
        ]

        for index, result in enumerate(self.batch_results, start=1):
            lines.append(
                f"{index:<6}{result['length']:<12}{result['score']}/6"
                f"{'':<8}{result['strength']}"
            )

        self.batch_results_text.configure(state="normal")
        self.batch_results_text.delete("1.0", "end")
        self.batch_results_text.insert("1.0", "\n".join(lines))
        self.batch_results_text.configure(state="disabled")

    def reset_batch_results(self):
        self.batch_total_label.configure(text="Total: -")
        self.batch_weak_label.configure(text="Weak: -")
        self.batch_moderate_label.configure(text="Moderate: -")
        self.batch_strong_label.configure(text="Strong: -")
        self.batch_average_label.configure(text="Average score: - / 6")

        for key in ("weak", "moderate", "strong"):
            self.batch_chart_bars[key].set(0)
            self.batch_chart_bars[f"{key}_label"].configure(text="0%")

        self.batch_results_text.configure(state="normal")
        self.batch_results_text.delete("1.0", "end")
        self.batch_results_text.configure(state="disabled")

    def export_batch_csv(self):
        self.save_batch_report("csv")

    def export_batch_txt(self):
        self.save_batch_report("txt")

    
    def save_batch_report(self, file_format):
        if not self.batch_results:
            self.batch_status_label.configure(
            text="Analyze a file before exporting.",
            text_color="#e74c3c"
        )
        return

        extension = file_format

        default_name = (
            "password_report.csv"
            if file_format == "csv"
            else "password_report.txt"
        )

        filename = filedialog.asksaveasfilename(
            parent=self,
            title=f"Save {file_format.upper()} report",
            initialfile=default_name,
            defaultextension=f".{extension}",
            filetypes=[
                (f"{file_format.upper()} files", f"*.{extension}"),
                ("All files", "*.*")
            ]
        )

        # Uživatel klikl na Cancel
        if not filename:
            return

        try:
            if file_format == "csv":
                export_to_csv(self.batch_results, filename)
            else:
                export_to_txt(self.batch_results, filename)

            self.batch_status_label.configure(
                text=f"Report successfully saved: {filename}",
                text_color="#2ecc71"
            )

        except Exception as error:
            self.batch_status_label.configure(
                text=f"Export error: {error}",
                text_color="#e74c3c"
            )


    # --------------------------------------------------
    # Počáteční zpráva
    # --------------------------------------------------

    def show_initial_message(self):

        label = ctk.CTkLabel(
            self.weakness_frame,
            text="Analyze a password to see its weaknesses.",
            font=("Arial", 13)
        )
        label.pack(pady=10)

    # --------------------------------------------------
    # Zobrazení / skrytí hesla
    # --------------------------------------------------

    def toggle_password(self):

        if self.show_password.get():
            self.password_entry.configure(show="")
        else:
            self.password_entry.configure(show="*")

    # --------------------------------------------------
    # Hlavní analýza
    # --------------------------------------------------

    def analyze(self):

        password = self.password_entry.get()

        if not password:
            self.display_error("Please enter a password.")
            return

        try:
            result = analyze_password(password)

            self.update_strength(result)
            self.update_visualizations(result)
            self.update_details(result)

            self.current_weaknesses = self.explain_weaknesses(result)
            self.display_weaknesses()

            self.update_idletasks()

        except Exception as error:
            self.display_error(f"Analysis error: {error}")

    # --------------------------------------------------
    # Aktualizace síly hesla
    # --------------------------------------------------

    def update_strength(self, result):
        """Update the strength label using the latest analysis result."""

        score = result["score"]

        # Strength is recalculated from the CURRENT result so the GUI
        # cannot keep displaying the previous password's classification.
        has_critical_weakness = any((
            result.get("is_common", False),
            result.get("all_same", False),
            result.get("is_sequence", False),
            result.get("has_sequential_chars", False)
        ))

        if has_critical_weakness or score <= 2:
            strength = "Weak"
        elif score <= 4:
            strength = "Moderate"
        else:
            strength = "Strong"

        color = self.strength_colors[strength]

        # Update the label and score on every analysis, including when
        # the new strength is the same as the previous one.
        self.strength_label.configure(
            text=f"Password strength: {strength}",
            text_color=color
        )
        self.score_label.configure(text=f"Score: {score} / 6")
        self.score_bar.configure(progress_color=color)
        self.score_bar.set(score / 6)
        self.strength_label.update_idletasks()

    # --------------------------------------------------
    # NOVÁ METODA: VIZUALIZACE SKÓRE A ENTROPIE
    # --------------------------------------------------

    def update_visualizations(self, result):

        # Jednotlivá bodovací kritéria
        criteria_results = {
            "length_8": result["length"] >= 8,
            "length_12": result["length"] >= 12,
            "lowercase": result["has_lowercase"],
            "uppercase": result["has_uppercase"],
            "digit": result["has_digit"],
            "special": result["has_special"]
        }

        # Aktualizace všech šesti ukazatelů
        for key, passed in criteria_results.items():

            label = self.criteria_labels[key]

            original_text = {
                "length_8": "Length ≥ 8",
                "length_12": "Length ≥ 12",
                "lowercase": "Lowercase letters",
                "uppercase": "Uppercase letters",
                "digit": "Digits",
                "special": "Special characters"
            }[key]

            if passed:
                label.configure(
                    text=f"{original_text}: +1",
                    text_color="#2ecc71"
                )
            else:
                label.configure(
                    text=f"{original_text}: 0",
                    text_color="#e74c3c"
                )

        # Entropie
        entropy = max(0.0, result["entropy"])

        self.entropy_label.configure(
            text=f"Entropy: {entropy:.2f} bits"
        )

        # Ukazatel zobrazuje rozsah 0–100 bitů.
        # Hodnoty nad 100 se zobrazí jako plný ukazatel.
        entropy_progress = min(entropy / 100, 1.0)

        self.entropy_bar.set(entropy_progress)

    # --------------------------------------------------
    # Podrobnosti analýzy
    # --------------------------------------------------

    def update_details(self, result):

        details = [
            f"Password length: {result['length']}",
            f"Lowercase letters: {result['has_lowercase']}",
            f"Uppercase letters: {result['has_uppercase']}",
            f"Digits: {result['has_digit']}",
            f"Special characters: {result['has_special']}",
            "",
            f"Entropy: {result['entropy']:.2f} bits",
            "",
            f"Common password: {result['is_common']}",
            f"Repeated characters: {result['all_same']}",
            f"Known sequence: {result['is_sequence']}",
            f"Sequential characters: {result['has_sequential_chars']}",
        ]

        crack_time = result.get("crack_time", {})

        if crack_time:
            details.extend([
                "",
                "Estimated crack times:",
                f"Online throttled: {crack_time.get('online_throttled', 'N/A')}",
                f"Online unthrottled: {crack_time.get('online_unthrottled', 'N/A')}",
                f"Offline slow: {crack_time.get('offline_slow', 'N/A')}",
                f"Offline fast: {crack_time.get('offline_fast', 'N/A')}",
            ])

        self.details_text.configure(state="normal")
        self.details_text.delete("1.0", "end")
        self.details_text.insert("1.0", "\n".join(details))
        self.details_text.configure(state="disabled")



        # --------------------------------------------------
    # Generování hesla
    # --------------------------------------------------

    def generate_password_gui(self):

        try:
            # Načtení délky hesla
            length = int(self.length_entry.get())

            # Generování hesla
            password = generate_password(
                length=length,
                use_lowercase=self.use_lowercase.get(),
                use_uppercase=self.use_uppercase.get(),
                use_digits=self.use_digits.get(),
                use_special=self.use_special.get()
            )

            # Zobrazení vygenerovaného hesla
            self.generated_password_entry.configure(
                state="normal"
            )

            self.generated_password_entry.delete(0, "end")
            self.generated_password_entry.insert(0, password)

            self.generated_password_entry.configure(
                state="readonly"
            )

            self.generator_status.configure(
                text="Password generated successfully.",
                text_color="#2ecc71"
            )

        except ValueError as error:

            self.generator_status.configure(
                text=str(error),
                text_color="#e74c3c"
            )

        except Exception as error:

            self.generator_status.configure(
                text=f"Generation error: {error}",
                text_color="#e74c3c"
            )

    # --------------------------------------------------
    # Kopírování hesla
    # --------------------------------------------------

    def copy_generated_password(self):

        password = self.generated_password_entry.get()

        if not password:
            self.generator_status.configure(
                text="Generate a password first.",
                text_color="#e74c3c"
            )
            return

        self.clipboard_clear()
        self.clipboard_append(password)
        self.update()

        self.generator_status.configure(
            text="Password copied to clipboard.",
            text_color="#2ecc71"
        )

    # --------------------------------------------------
    # Analýza vygenerovaného hesla
    # --------------------------------------------------

    def analyze_generated_password(self):

        password = self.generated_password_entry.get()

        if not password:
            self.generator_status.configure(
                text="Generate a password first.",
                text_color="#e74c3c"
            )
            return

        # Přepnutí na hlavní analyzátor a přenos hesla
        self.show_page("analysis")
        self.password_entry.delete(0, "end")
        self.password_entry.insert(0, password)

        # Spuštění běžné analýzy
        self.analyze()

        # Posunutí okna na začátek
        self.main_scroll._parent_canvas.yview_moveto(0)

    # --------------------------------------------------
    # Vyhodnocení slabin
    # --------------------------------------------------

    def explain_weaknesses(self, result):

        explanations = {
            "is_common": {
                "title": "Common password",
                "explanation": (
                    "This password or part of it is commonly used. "
                    "Attackers can try popular passwords first."
                ),
                "recommendation": (
                    "Use a unique password that is not based on "
                    "common words or predictable combinations."
                )
            },

            "all_same": {
                "title": "Repeated characters",
                "explanation": (
                    "The password consists of only one repeated "
                    "character, making it highly predictable."
                ),
                "recommendation": (
                    "Use a varied combination of characters."
                )
            },

            "is_sequence": {
                "title": "Known sequence",
                "explanation": (
                    "The password contains a known weak sequence "
                    "that can be easily guessed."
                ),
                "recommendation": (
                    "Avoid predictable sequences and use a unique "
                    "combination of characters."
                )
            },

            "has_sequential_chars": {
                "title": "Sequential characters",
                "explanation": (
                    "The password contains consecutive characters, "
                    "such as ABCD or 1234."
                ),
                "recommendation": (
                    "Avoid predictable character patterns."
                )
            },

            "has_lowercase": {
                "title": "Missing lowercase letters",
                "explanation": (
                    "The password does not contain lowercase letters."
                ),
                "recommendation": (
                    "Consider adding lowercase letters."
                )
            },

            "has_uppercase": {
                "title": "Missing uppercase letters",
                "explanation": (
                    "The password does not contain uppercase letters."
                ),
                "recommendation": (
                    "Consider adding uppercase letters."
                )
            },

            "has_digit": {
                "title": "Missing digits",
                "explanation": (
                    "The password does not contain any digits."
                ),
                "recommendation": (
                    "Consider adding digits in unpredictable positions."
                )
            },

            "has_special": {
                "title": "Missing special characters",
                "explanation": (
                    "The password does not contain special characters."
                ),
                "recommendation": (
                    "Consider using special characters to increase "
                    "character variety."
                )
            }
        }

        weaknesses = []

        for key, information in explanations.items():

            if key not in result:
                continue

            if key in (
                "is_common",
                "all_same",
                "is_sequence",
                "has_sequential_chars"
            ):
                is_weak = bool(result[key])
            else:
                is_weak = not bool(result[key])

            if is_weak:
                weaknesses.append(information)

        if result["length"] < 12:
            weaknesses.append({
                "title": "Password too short",
                "explanation": (
                    "The password contains fewer than 12 characters. "
                    "Longer passwords generally provide better "
                    "resistance against guessing."
                ),
                "recommendation": (
                    "Consider using at least 12 characters, "
                    "preferably a longer unique passphrase."
                )
            })

        return weaknesses

    # --------------------------------------------------
    # Vykreslení slabin a doporučení
    # --------------------------------------------------

    def display_weaknesses(self):

        for widget in self.weakness_frame.winfo_children():
            widget.destroy()

        if not self.current_weaknesses:

            success_label = ctk.CTkLabel(
                self.weakness_frame,
                text="No obvious weaknesses detected!",
                font=("Arial", 14, "bold"),
                text_color="#2ecc71"
            )
            success_label.pack(pady=15)

            return

        for weakness in self.current_weaknesses:

            item_frame = ctk.CTkFrame(self.weakness_frame)
            item_frame.pack(
                fill="x",
                padx=5,
                pady=5
            )

            title_button = ctk.CTkButton(
                item_frame,
                text=f"+  {weakness['title']}",
                anchor="w",
                fg_color="#922b21",
                hover_color="#641e16",
                font=("Arial", 13, "bold")
            )
            title_button.pack(
                fill="x",
                padx=5,
                pady=5
            )

            explanation_frame = ctk.CTkFrame(
                item_frame,
                fg_color="transparent"
            )

            explanation_label = ctk.CTkLabel(
                explanation_frame,
                text=(
                    f"Why is this a problem?\n"
                    f"{weakness['explanation']}\n\n"
                    f"Recommendation:\n"
                    f"{weakness['recommendation']}"
                ),
                font=("Arial", 12),
                justify="left",
                anchor="w",
                wraplength=600
            )

            explanation_label.pack(
                fill="x",
                padx=10,
                pady=10
            )

            def toggle_explanation(
                frame=explanation_frame,
                button=title_button,
                title=weakness["title"]
            ):

                if frame.winfo_manager():
                    frame.pack_forget()
                    button.configure(text=f"+  {title}")

                else:
                    frame.pack(
                        fill="x",
                        padx=5,
                        pady=(0, 5)
                    )
                    button.configure(text=f"-  {title}")

            title_button.configure(command=toggle_explanation)

    # --------------------------------------------------
    # Chybová zpráva
    # --------------------------------------------------

    def display_error(self, message):

        self.strength_label.configure(
            text=message,
            text_color="#e74c3c"
        )

        self.score_label.configure(
            text="Score: - / 6"
        )

        self.score_bar.set(0)

        self.details_text.configure(state="normal")
        self.details_text.delete("1.0", "end")
        self.details_text.configure(state="disabled")

        # Reset bodovacích kritérií
        for key, label in self.criteria_labels.items():

            original_text = {
                "length_8": "Length ≥ 8",
                "length_12": "Length ≥ 12",
                "lowercase": "Lowercase letters",
                "uppercase": "Uppercase letters",
                "digit": "Digits",
                "special": "Special characters"
            }[key]

            label.configure(
                text=f"{original_text}: -",
                text_color="gray"
            )

        # Reset entropie
        self.entropy_label.configure(
            text="Entropy: - bits"
        )
        self.entropy_bar.set(0)

        self.current_weaknesses = []
        self.display_weaknesses()

        self.update_idletasks()

    def toggle_password(self):
        if self.show_password.get():
            self.password_entry.configure(show="")
        else:
            self.password_entry.configure(show="*")

if __name__ == "__main__":
    app = PasswordAnalyzerGUI()
    app.mainloop()
