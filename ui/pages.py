"""Individual feature pages for the Password Security GUI."""

import base64
import io
import threading
import tkinter as tk

import customtkinter as ctk
from PIL import Image

from security.breach_checker import BreachCheckError, check_password_breach
from security.passphrase_generator import generate_passphrase
from security.password_checker import check_password_strength
from security.password_generator import generate_password
from security.two_factor import get_current_totp, setup_totp, verify_totp

# Refined dark charcoal palette
BG_APP = "#141518"
BG_PANEL = "#1d1f24"
BG_SUBPANEL = "#252830"
BG_INPUT = "#121316"
BORDER_COLOR = "#2c303a"

TEXT_PRIMARY = "#f1f3f5"
TEXT_SECONDARY = "#9ca3af"
TEXT_MUTED = "#6b7280"

ACCENT_GREEN = "#2b8a3e"
ACCENT_GREEN_HOVER = "#2f9e44"
TEXT_GREEN = "#40c057"
BG_GREEN_SUBTLE = "#16291d"

TEXT_RED = "#fa5252"
BG_RED_SUBTLE = "#2b1719"

TEXT_YELLOW = "#fab005"
BTN_NEUTRAL = "#2c303a"
BTN_NEUTRAL_HOVER = "#383d49"

FONT_MONO = "Consolas"


def _copy_to_clipboard(widget: ctk.CTkBaseClass, text: str, feedback_label: ctk.CTkLabel) -> None:
    """Copy text to system clipboard and show temporary inline confirmation."""
    if not text:
        return
    widget.clipboard_clear()
    widget.clipboard_append(text)
    widget.update()
    feedback_label.configure(text="Copied to clipboard.", text_color=TEXT_GREEN)
    widget.after(2000, lambda: feedback_label.configure(text=""))


def _make_card(parent: ctk.CTkBaseClass) -> ctk.CTkFrame:
    """Create a clean, flat dark panel with a subtle 1px border."""
    return ctk.CTkFrame(
        parent,
        fg_color=BG_PANEL,
        corner_radius=6,
        border_width=1,
        border_color=BORDER_COLOR,
    )


def _make_header(parent: ctk.CTkBaseClass, title: str, subtitle: str) -> None:
    """Render consistent page title and subtitle."""
    ctk.CTkLabel(
        parent,
        text=title,
        font=ctk.CTkFont(size=22, weight="bold"),
        text_color=TEXT_PRIMARY,
    ).grid(row=0, column=0, sticky="w", pady=(0, 4))

    ctk.CTkLabel(
        parent,
        text=subtitle,
        font=ctk.CTkFont(size=13),
        text_color=TEXT_SECONDARY,
    ).grid(row=1, column=0, sticky="w", pady=(0, 18))


class StrengthVerifierPage(ctk.CTkFrame):
    """Page 1: Password Strength Verifier."""

    def __init__(self, master: ctk.CTkBaseClass) -> None:
        super().__init__(master, fg_color="transparent")
        self.grid_columnconfigure(0, weight=1)

        _make_header(
            self,
            "Password Strength Verifier",
            "Evaluate password length, character diversity, and estimated entropy.",
        )

        panel = _make_card(self)
        panel.grid(row=2, column=0, sticky="ew")
        panel.grid_columnconfigure(0, weight=1)

        # Input row
        input_row = ctk.CTkFrame(panel, fg_color="transparent")
        input_row.grid(row=0, column=0, sticky="ew", padx=20, pady=(20, 14))
        input_row.grid_columnconfigure(0, weight=1)

        self.password_entry = ctk.CTkEntry(
            input_row,
            placeholder_text="Enter a password to evaluate...",
            show="*",
            height=40,
            fg_color=BG_INPUT,
            border_color=BORDER_COLOR,
            text_color=TEXT_PRIMARY,
            font=ctk.CTkFont(size=13),
        )
        self.password_entry.grid(row=0, column=0, sticky="ew", padx=(0, 10))
        self.password_entry.bind("<Return>", lambda _e: self._on_check())

        self.show_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            input_row,
            text="Show",
            variable=self.show_var,
            command=self._toggle_visibility,
            width=66,
            fg_color=ACCENT_GREEN,
            hover_color=ACCENT_GREEN_HOVER,
            text_color=TEXT_SECONDARY,
        ).grid(row=0, column=1, padx=(0, 10))

        ctk.CTkButton(
            input_row,
            text="Analyze",
            width=110,
            height=40,
            fg_color=ACCENT_GREEN,
            hover_color=ACCENT_GREEN_HOVER,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_check,
        ).grid(row=0, column=2)

        # Strength bar + label
        status_row = ctk.CTkFrame(panel, fg_color="transparent")
        status_row.grid(row=1, column=0, sticky="ew", padx=20, pady=(0, 6))
        status_row.grid_columnconfigure(0, weight=1)

        self.strength_label = ctk.CTkLabel(
            status_row,
            text="Strength: -",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color=TEXT_PRIMARY,
        )
        self.strength_label.grid(row=0, column=0, sticky="w")

        self.metrics_label = ctk.CTkLabel(
            status_row,
            text="Length: -   |   Entropy: - bits   |   Pool: -",
            font=ctk.CTkFont(size=12),
            text_color=TEXT_SECONDARY,
        )
        self.metrics_label.grid(row=0, column=1, sticky="e")

        self.strength_bar = ctk.CTkProgressBar(
            panel,
            height=8,
            corner_radius=4,
            fg_color=BG_INPUT,
            progress_color=BORDER_COLOR,
        )
        self.strength_bar.set(0)
        self.strength_bar.grid(row=2, column=0, sticky="ew", padx=20, pady=(0, 16))

        # Character diversity badges
        div_frame = ctk.CTkFrame(panel, fg_color="transparent")
        div_frame.grid(row=3, column=0, sticky="ew", padx=20, pady=(0, 16))
        for i in range(4):
            div_frame.grid_columnconfigure(i, weight=1)

        self.div_badges: dict[str, ctk.CTkLabel] = {}
        for idx, (key, title) in enumerate([
            ("lowercase", "Lowercase (a-z)"),
            ("uppercase", "Uppercase (A-Z)"),
            ("digits", "Digits (0-9)"),
            ("symbols", "Symbols (!@#$)"),
        ]):
            badge = ctk.CTkLabel(
                div_frame,
                text=title,
                height=32,
                corner_radius=4,
                fg_color=BG_SUBPANEL,
                text_color=TEXT_MUTED,
                font=ctk.CTkFont(size=12),
            )
            pad_right = 8 if idx < 3 else 0
            badge.grid(row=0, column=idx, sticky="ew", padx=(0, pad_right))
            self.div_badges[key] = badge

        # Suggestions box
        sug_box = ctk.CTkFrame(panel, fg_color=BG_SUBPANEL, corner_radius=4, border_width=1, border_color=BORDER_COLOR)
        sug_box.grid(row=4, column=0, sticky="ew", padx=20, pady=(0, 20))
        sug_box.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            sug_box,
            text="Suggestions",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=TEXT_PRIMARY,
        ).grid(row=0, column=0, sticky="w", padx=14, pady=(10, 4))

        self.suggestions_label = ctk.CTkLabel(
            sug_box,
            text="Enter a password above and click Analyze.",
            font=ctk.CTkFont(size=13),
            text_color=TEXT_SECONDARY,
            justify="left",
            anchor="w",
        )
        self.suggestions_label.grid(row=1, column=0, sticky="w", padx=14, pady=(0, 12))

    def _toggle_visibility(self) -> None:
        self.password_entry.configure(show="" if self.show_var.get() else "*")

    def _on_check(self) -> None:
        pwd = self.password_entry.get()
        if not pwd:
            self.strength_label.configure(text="Strength: Enter a password", text_color=TEXT_RED)
            self.strength_bar.set(0)
            return

        result = check_password_strength(pwd)
        score = result["score"]

        if score <= 1:
            color = TEXT_RED
        elif score == 2:
            color = TEXT_YELLOW
        else:
            color = TEXT_GREEN

        self.strength_label.configure(text=f"Strength: {result['strength']}", text_color=color)
        self.metrics_label.configure(
            text=f"Length: {result['length']}   |   Entropy: {result['entropy_bits']} bits   |   Pool: {result['pool_size']}"
        )
        self.strength_bar.configure(progress_color=color)
        self.strength_bar.set((score + 1) / 5.0)

        div = result["character_diversity"]
        for key, badge in self.div_badges.items():
            if div[key]:
                badge.configure(fg_color=BG_GREEN_SUBTLE, text_color=TEXT_GREEN)
            else:
                badge.configure(fg_color=BG_SUBPANEL, text_color=TEXT_MUTED)

        self.suggestions_label.configure(text="\n".join(f"- {s}" for s in result["suggestions"]))


class PasswordGeneratorPage(ctk.CTkFrame):
    """Page 2: Secure Password Generator."""

    def __init__(self, master: ctk.CTkBaseClass) -> None:
        super().__init__(master, fg_color="transparent")
        self.grid_columnconfigure(0, weight=1)

        _make_header(
            self,
            "Secure Password Generator",
            "Generate cryptographically secure random passwords using Python's secrets module.",
        )

        panel = _make_card(self)
        panel.grid(row=2, column=0, sticky="ew")
        panel.grid_columnconfigure(0, weight=1)

        # Length row
        len_row = ctk.CTkFrame(panel, fg_color="transparent")
        len_row.grid(row=0, column=0, sticky="ew", padx=20, pady=(20, 14))
        len_row.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(len_row, text="Password Length", text_color=TEXT_PRIMARY, font=ctk.CTkFont(size=13, weight="bold")).grid(
            row=0, column=0, padx=(0, 14)
        )

        self.length_slider = ctk.CTkSlider(
            len_row,
            from_=6,
            to=64,
            number_of_steps=58,
            button_color=ACCENT_GREEN,
            button_hover_color=ACCENT_GREEN_HOVER,
            progress_color=ACCENT_GREEN,
            command=self._on_slider,
        )
        self.length_slider.set(16)
        self.length_slider.grid(row=0, column=1, sticky="ew", padx=(0, 14))

        self.len_badge = ctk.CTkLabel(
            len_row,
            text="16 chars",
            width=74,
            height=28,
            corner_radius=4,
            fg_color=BG_SUBPANEL,
            text_color=TEXT_PRIMARY,
            font=ctk.CTkFont(family=FONT_MONO, size=12, weight="bold"),
        )
        self.len_badge.grid(row=0, column=2)

        # Options 2x2 grid
        opts_box = ctk.CTkFrame(panel, fg_color=BG_SUBPANEL, corner_radius=4, border_width=1, border_color=BORDER_COLOR)
        opts_box.grid(row=1, column=0, sticky="ew", padx=20, pady=(0, 16))
        opts_box.grid_columnconfigure((0, 1), weight=1)

        self.upper_var = ctk.BooleanVar(value=True)
        self.lower_var = ctk.BooleanVar(value=True)
        self.digits_var = ctk.BooleanVar(value=True)
        self.symbols_var = ctk.BooleanVar(value=True)

        options = [
            ("Uppercase Letters (A-Z)", self.upper_var),
            ("Lowercase Letters (a-z)", self.lower_var),
            ("Numeric Digits (0-9)", self.digits_var),
            ("Special Symbols (!@#$)", self.symbols_var),
        ]
        for idx, (label, var) in enumerate(options):
            r, c = divmod(idx, 2)
            ctk.CTkCheckBox(
                opts_box,
                text=label,
                variable=var,
                fg_color=ACCENT_GREEN,
                hover_color=ACCENT_GREEN_HOVER,
                text_color=TEXT_PRIMARY,
            ).grid(row=r, column=c, sticky="w", padx=16, pady=10)

        # Output row
        out_row = ctk.CTkFrame(panel, fg_color="transparent")
        out_row.grid(row=2, column=0, sticky="ew", padx=20, pady=(0, 8))
        out_row.grid_columnconfigure(0, weight=1)

        self.output_entry = ctk.CTkEntry(
            out_row,
            height=44,
            fg_color=BG_INPUT,
            border_color=BORDER_COLOR,
            text_color=TEXT_GREEN,
            font=ctk.CTkFont(family=FONT_MONO, size=15),
        )
        self.output_entry.grid(row=0, column=0, sticky="ew", padx=(0, 10))

        ctk.CTkButton(
            out_row,
            text="Generate",
            width=110,
            height=44,
            fg_color=ACCENT_GREEN,
            hover_color=ACCENT_GREEN_HOVER,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_generate,
        ).grid(row=0, column=1, padx=(0, 8))

        ctk.CTkButton(
            out_row,
            text="Copy",
            width=84,
            height=44,
            fg_color=BTN_NEUTRAL,
            hover_color=BTN_NEUTRAL_HOVER,
            command=lambda: _copy_to_clipboard(self, self.output_entry.get(), self.status_label),
        ).grid(row=0, column=2)

        self.status_label = ctk.CTkLabel(panel, text="", font=ctk.CTkFont(size=12), text_color=TEXT_SECONDARY)
        self.status_label.grid(row=3, column=0, sticky="w", padx=20, pady=(4, 18))

    def _on_slider(self, value: float) -> None:
        self.len_badge.configure(text=f"{int(value)} chars")

    def _on_generate(self) -> None:
        try:
            res = generate_password(
                length=int(self.length_slider.get()),
                use_uppercase=self.upper_var.get(),
                use_lowercase=self.lower_var.get(),
                use_digits=self.digits_var.get(),
                use_symbols=self.symbols_var.get(),
            )
            self.output_entry.delete(0, tk.END)
            self.output_entry.insert(0, res["password"])
            self.status_label.configure(
                text=f"Estimated Entropy: {res['entropy_bits']} bits",
                text_color=TEXT_SECONDARY,
            )
        except ValueError as exc:
            self.status_label.configure(text=str(exc), text_color=TEXT_RED)


class PassphraseGeneratorPage(ctk.CTkFrame):
    """Page 3: Diceware Passphrase Generator."""

    def __init__(self, master: ctk.CTkBaseClass) -> None:
        super().__init__(master, fg_color="transparent")
        self.grid_columnconfigure(0, weight=1)

        _make_header(
            self,
            "Passphrase Generator",
            "Generate memorable high-entropy passphrases using random dictionary words.",
        )

        panel = _make_card(self)
        panel.grid(row=2, column=0, sticky="ew")
        panel.grid_columnconfigure(0, weight=1)

        # Word count slider row
        word_row = ctk.CTkFrame(panel, fg_color="transparent")
        word_row.grid(row=0, column=0, sticky="ew", padx=20, pady=(20, 12))
        word_row.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(word_row, text="Word Count", text_color=TEXT_PRIMARY, font=ctk.CTkFont(size=13, weight="bold")).grid(
            row=0, column=0, padx=(0, 14)
        )

        self.words_slider = ctk.CTkSlider(
            word_row,
            from_=3,
            to=12,
            number_of_steps=9,
            button_color=ACCENT_GREEN,
            button_hover_color=ACCENT_GREEN_HOVER,
            progress_color=ACCENT_GREEN,
            command=lambda v: self.words_badge.configure(text=f"{int(v)} words"),
        )
        self.words_slider.set(5)
        self.words_slider.grid(row=0, column=1, sticky="ew", padx=(0, 14))

        self.words_badge = ctk.CTkLabel(
            word_row,
            text="5 words",
            width=74,
            height=28,
            corner_radius=4,
            fg_color=BG_SUBPANEL,
            text_color=TEXT_PRIMARY,
            font=ctk.CTkFont(family=FONT_MONO, size=12, weight="bold"),
        )
        self.words_badge.grid(row=0, column=2)

        # Separator & capitalization row
        opts_box = ctk.CTkFrame(panel, fg_color=BG_SUBPANEL, corner_radius=4, border_width=1, border_color=BORDER_COLOR)
        opts_box.grid(row=1, column=0, sticky="ew", padx=20, pady=(0, 16))

        ctk.CTkLabel(opts_box, text="Separator:", text_color=TEXT_PRIMARY, font=ctk.CTkFont(size=13)).grid(
            row=0, column=0, padx=(16, 8), pady=10
        )
        self.sep_entry = ctk.CTkEntry(
            opts_box,
            width=64,
            height=32,
            fg_color=BG_INPUT,
            border_color=BORDER_COLOR,
            text_color=TEXT_PRIMARY,
            font=ctk.CTkFont(family=FONT_MONO, size=13),
        )
        self.sep_entry.insert(0, "-")
        self.sep_entry.grid(row=0, column=1, padx=(0, 24), pady=10)

        self.cap_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            opts_box,
            text="Capitalize Words",
            variable=self.cap_var,
            fg_color=ACCENT_GREEN,
            hover_color=ACCENT_GREEN_HOVER,
            text_color=TEXT_PRIMARY,
        ).grid(row=0, column=2, pady=10)

        # Output row
        out_row = ctk.CTkFrame(panel, fg_color="transparent")
        out_row.grid(row=2, column=0, sticky="ew", padx=20, pady=(0, 8))
        out_row.grid_columnconfigure(0, weight=1)

        self.output_entry = ctk.CTkEntry(
            out_row,
            height=44,
            fg_color=BG_INPUT,
            border_color=BORDER_COLOR,
            text_color=TEXT_GREEN,
            font=ctk.CTkFont(family=FONT_MONO, size=14),
        )
        self.output_entry.grid(row=0, column=0, sticky="ew", padx=(0, 10))

        ctk.CTkButton(
            out_row,
            text="Generate",
            width=110,
            height=44,
            fg_color=ACCENT_GREEN,
            hover_color=ACCENT_GREEN_HOVER,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_generate,
        ).grid(row=0, column=1, padx=(0, 8))

        ctk.CTkButton(
            out_row,
            text="Copy",
            width=84,
            height=44,
            fg_color=BTN_NEUTRAL,
            hover_color=BTN_NEUTRAL_HOVER,
            command=lambda: _copy_to_clipboard(self, self.output_entry.get(), self.status_label),
        ).grid(row=0, column=2)

        self.status_label = ctk.CTkLabel(panel, text="", font=ctk.CTkFont(size=12), text_color=TEXT_SECONDARY)
        self.status_label.grid(row=3, column=0, sticky="w", padx=20, pady=(4, 18))

    def _on_generate(self) -> None:
        try:
            res = generate_passphrase(
                num_words=int(self.words_slider.get()),
                separator=self.sep_entry.get(),
                capitalize=self.cap_var.get(),
            )
            self.output_entry.delete(0, tk.END)
            self.output_entry.insert(0, res["passphrase"])
            self.status_label.configure(
                text=f"Estimated Entropy: {res['entropy_bits']} bits (Wordlist: {res['wordlist_size']} words)",
                text_color=TEXT_SECONDARY,
            )
        except ValueError as exc:
            self.status_label.configure(text=str(exc), text_color=TEXT_RED)


class TwoFactorPage(ctk.CTkFrame):
    """Page 4: Two-Factor Authentication (TOTP)."""

    def __init__(self, master: ctk.CTkBaseClass) -> None:
        super().__init__(master, fg_color="transparent")
        self.grid_columnconfigure(0, weight=1)
        self.current_secret: str = ""
        self._qr_image_ref = None
        self._timer_job: str | None = None

        _make_header(
            self,
            "Two-Factor Authentication (TOTP)",
            "Generate a TOTP secret and QR code, view the live 6-digit code, and verify codes.",
        )

        panel = _make_card(self)
        panel.grid(row=2, column=0, sticky="ew")
        panel.grid_columnconfigure(1, weight=1)

        # Account setup row
        setup_row = ctk.CTkFrame(panel, fg_color="transparent")
        setup_row.grid(row=0, column=0, columnspan=2, sticky="ew", padx=20, pady=(20, 16))
        setup_row.grid_columnconfigure(0, weight=1)

        self.account_entry = ctk.CTkEntry(
            setup_row,
            placeholder_text="Account (e.g. student@univ-ouargla.dz)",
            height=38,
            fg_color=BG_INPUT,
            border_color=BORDER_COLOR,
            text_color=TEXT_PRIMARY,
        )
        self.account_entry.insert(0, "student@univ-ouargla.dz")
        self.account_entry.grid(row=0, column=0, sticky="ew", padx=(0, 10))

        ctk.CTkButton(
            setup_row,
            text="Generate Secret & QR",
            width=170,
            height=38,
            fg_color=ACCENT_GREEN,
            hover_color=ACCENT_GREEN_HOVER,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_setup,
        ).grid(row=0, column=1)

        # Left column: QR container
        qr_box = ctk.CTkFrame(panel, fg_color=BG_SUBPANEL, corner_radius=6, border_width=1, border_color=BORDER_COLOR)
        qr_box.grid(row=1, column=0, padx=(20, 18), pady=(0, 20), sticky="nw")

        self.qr_label = ctk.CTkLabel(
            qr_box,
            text="QR Code\n(Click Generate)",
            width=184,
            height=184,
            fg_color=BG_INPUT,
            text_color=TEXT_MUTED,
            corner_radius=4,
        )
        self.qr_label.pack(padx=8, pady=8)

        # Right column: Secret, live code, countdown bar, verification
        info = ctk.CTkFrame(panel, fg_color="transparent")
        info.grid(row=1, column=1, sticky="nsew", padx=(0, 20), pady=(0, 20))
        info.grid_columnconfigure(0, weight=1)

        secret_row = ctk.CTkFrame(info, fg_color="transparent")
        secret_row.grid(row=0, column=0, sticky="ew", pady=(0, 12))
        secret_row.grid_columnconfigure(0, weight=1)

        self.secret_label = ctk.CTkLabel(
            secret_row,
            text="Secret Key: -",
            font=ctk.CTkFont(family=FONT_MONO, size=12),
            text_color=TEXT_PRIMARY,
            anchor="w",
        )
        self.secret_label.grid(row=0, column=0, sticky="w")

        ctk.CTkButton(
            secret_row,
            text="Copy Secret",
            width=96,
            height=28,
            fg_color=BTN_NEUTRAL,
            hover_color=BTN_NEUTRAL_HOVER,
            font=ctk.CTkFont(size=12),
            command=lambda: _copy_to_clipboard(self, self.current_secret, self.verify_result_label),
        ).grid(row=0, column=1, sticky="e")

        code_box = ctk.CTkFrame(info, fg_color=BG_SUBPANEL, corner_radius=4, border_width=1, border_color=BORDER_COLOR)
        code_box.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        code_box.grid_columnconfigure(0, weight=1)

        self.totp_code_label = ctk.CTkLabel(
            code_box,
            text="------",
            font=ctk.CTkFont(family=FONT_MONO, size=26, weight="bold"),
            text_color=TEXT_GREEN,
        )
        self.totp_code_label.grid(row=0, column=0, sticky="w", padx=14, pady=(10, 0))

        self.timer_label = ctk.CTkLabel(
            code_box,
            text="Expires in --s",
            font=ctk.CTkFont(size=12),
            text_color=TEXT_SECONDARY,
        )
        self.timer_label.grid(row=0, column=1, sticky="e", padx=14, pady=(10, 0))

        self.timer_bar = ctk.CTkProgressBar(
            code_box,
            height=5,
            corner_radius=2,
            fg_color=BG_INPUT,
            progress_color=ACCENT_GREEN,
        )
        self.timer_bar.set(0)
        self.timer_bar.grid(row=1, column=0, columnspan=2, sticky="ew", padx=14, pady=(8, 12))

        verify_row = ctk.CTkFrame(info, fg_color="transparent")
        verify_row.grid(row=2, column=0, sticky="ew")
        verify_row.grid_columnconfigure(0, weight=1)

        self.code_entry = ctk.CTkEntry(
            verify_row,
            placeholder_text="Enter 6-digit code to verify",
            height=38,
            fg_color=BG_INPUT,
            border_color=BORDER_COLOR,
            text_color=TEXT_PRIMARY,
            font=ctk.CTkFont(family=FONT_MONO, size=14),
        )
        self.code_entry.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        self.code_entry.bind("<Return>", lambda _e: self._on_verify())

        ctk.CTkButton(
            verify_row,
            text="Verify",
            width=94,
            height=38,
            fg_color=BTN_NEUTRAL,
            hover_color=BTN_NEUTRAL_HOVER,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_verify,
        ).grid(row=0, column=1)

        self.verify_result_label = ctk.CTkLabel(
            info,
            text="",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=TEXT_SECONDARY,
            anchor="w",
        )
        self.verify_result_label.grid(row=3, column=0, sticky="w", pady=(8, 0))

    def _on_setup(self) -> None:
        account = self.account_entry.get().strip() or "student@univ-ouargla.dz"
        data = setup_totp(account_name=account)
        self.current_secret = data["secret"]
        self.secret_label.configure(text=f"Secret: {self.current_secret}")
        self.verify_result_label.configure(text="")

        img_bytes = base64.b64decode(data["qr_code_base64"])
        pil_img = Image.open(io.BytesIO(img_bytes))
        self._qr_image_ref = ctk.CTkImage(light_image=pil_img, dark_image=pil_img, size=(184, 184))
        self.qr_label.configure(image=self._qr_image_ref, text="")

        self._refresh_totp_display()

    def _refresh_totp_display(self) -> None:
        if self._timer_job is not None:
            self.after_cancel(self._timer_job)
            self._timer_job = None

        if not self.current_secret:
            return

        info = get_current_totp(self.current_secret)
        rem = info["remaining_seconds"]
        self.totp_code_label.configure(text=info["code"])
        self.timer_label.configure(text=f"Expires in {rem}s")
        self.timer_bar.set(rem / 30.0)
        self._timer_job = self.after(1000, self._refresh_totp_display)

    def _on_verify(self) -> None:
        if not self.current_secret:
            self.verify_result_label.configure(text="Generate a TOTP secret first.", text_color=TEXT_RED)
            return
        try:
            res = verify_totp(self.current_secret, self.code_entry.get())
            color = TEXT_GREEN if res["valid"] else TEXT_RED
            self.verify_result_label.configure(text=res["message"], text_color=color)
        except ValueError as exc:
            self.verify_result_label.configure(text=str(exc), text_color=TEXT_RED)


class BreachCheckerPage(ctk.CTkFrame):
    """Page 5: Breached Password Analysis (Have I Been Pwned k-anonymity)."""

    def __init__(self, master: ctk.CTkBaseClass) -> None:
        super().__init__(master, fg_color="transparent")
        self.grid_columnconfigure(0, weight=1)

        _make_header(
            self,
            "Breached Password Analysis",
            "Check passwords against Have I Been Pwned using k-anonymity (only 5-char SHA-1 prefix sent).",
        )

        panel = _make_card(self)
        panel.grid(row=2, column=0, sticky="ew")
        panel.grid_columnconfigure(0, weight=1)

        input_row = ctk.CTkFrame(panel, fg_color="transparent")
        input_row.grid(row=0, column=0, sticky="ew", padx=20, pady=(20, 16))
        input_row.grid_columnconfigure(0, weight=1)

        self.password_entry = ctk.CTkEntry(
            input_row,
            placeholder_text="Enter a password to check...",
            show="*",
            height=40,
            fg_color=BG_INPUT,
            border_color=BORDER_COLOR,
            text_color=TEXT_PRIMARY,
        )
        self.password_entry.grid(row=0, column=0, sticky="ew", padx=(0, 10))
        self.password_entry.bind("<Return>", lambda _e: self._on_check())

        self.show_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            input_row,
            text="Show",
            variable=self.show_var,
            command=self._toggle_visibility,
            width=66,
            fg_color=ACCENT_GREEN,
            hover_color=ACCENT_GREEN_HOVER,
            text_color=TEXT_SECONDARY,
        ).grid(row=0, column=1, padx=(0, 10))

        self.check_btn = ctk.CTkButton(
            input_row,
            text="Check Breaches",
            width=136,
            height=40,
            fg_color=ACCENT_GREEN,
            hover_color=ACCENT_GREEN_HOVER,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_check,
        )
        self.check_btn.grid(row=0, column=2)

        self.status_box = ctk.CTkFrame(
            panel,
            fg_color=BG_SUBPANEL,
            corner_radius=4,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        self.status_box.grid(row=1, column=0, sticky="ew", padx=20, pady=(0, 20))
        self.status_box.grid_columnconfigure(0, weight=1)

        self.result_label = ctk.CTkLabel(
            self.status_box,
            text="Status: Waiting for input.",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        )
        self.result_label.grid(row=0, column=0, sticky="w", padx=14, pady=(12, 4))

        self.detail_label = ctk.CTkLabel(
            self.status_box,
            text="Your plaintext password never leaves this device.",
            font=ctk.CTkFont(size=12),
            text_color=TEXT_SECONDARY,
            anchor="w",
        )
        self.detail_label.grid(row=1, column=0, sticky="w", padx=14, pady=(0, 12))

    def _toggle_visibility(self) -> None:
        self.password_entry.configure(show="" if self.show_var.get() else "*")

    def _on_check(self) -> None:
        pwd = self.password_entry.get()
        if not pwd:
            self.status_box.configure(fg_color=BG_RED_SUBTLE, border_color=TEXT_RED)
            self.result_label.configure(text="Please enter a password.", text_color=TEXT_RED)
            return

        self.check_btn.configure(state="disabled")
        self.status_box.configure(fg_color=BG_SUBPANEL, border_color=BORDER_COLOR)
        self.result_label.configure(text="Checking Have I Been Pwned...", text_color=TEXT_SECONDARY)
        self.detail_label.configure(text="Sending 5-character SHA-1 prefix only.")

        def worker() -> None:
            try:
                res = check_password_breach(pwd)
                self.after(0, lambda: self._display_result(res))
            except BreachCheckError as exc:
                self.after(0, lambda: self._display_error(str(exc)))
            finally:
                self.after(0, lambda: self.check_btn.configure(state="normal"))

        threading.Thread(target=worker, daemon=True).start()

    def _display_result(self, res: dict) -> None:
        if res["breached"]:
            self.status_box.configure(fg_color=BG_RED_SUBTLE, border_color=TEXT_RED)
            self.result_label.configure(text=res["message"], text_color=TEXT_RED)
        else:
            self.status_box.configure(fg_color=BG_GREEN_SUBTLE, border_color=ACCENT_GREEN)
            self.result_label.configure(text=res["message"], text_color=TEXT_GREEN)

        self.detail_label.configure(
            text=f"SHA-1 Prefix Queried: {res['hash_prefix']}   |   Occurrences: {res['count']:,}"
        )

    def _display_error(self, msg: str) -> None:
        self.status_box.configure(fg_color=BG_RED_SUBTLE, border_color=TEXT_RED)
        self.result_label.configure(text=f"Error: {msg}", text_color=TEXT_RED)
        self.detail_label.configure(text="Check your internet connection and try again.")
