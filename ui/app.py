"""Main application window for the Password Security GUI."""

import customtkinter as ctk

from ui.pages import (
    ACCENT_GREEN,
    BG_APP,
    BG_PANEL,
    BG_SUBPANEL,
    BORDER_COLOR,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    BreachCheckerPage,
    PassphraseGeneratorPage,
    PasswordGeneratorPage,
    StrengthVerifierPage,
    TwoFactorPage,
)


class PasswordSecurityApp(ctk.CTk):
    """Main dark-theme application window with 5-section sidebar navigation."""

    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")

        self.title("Password Security Module")
        self.geometry("940x580")
        self.minsize(820, 520)
        self.configure(fg_color=BG_APP)

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Left sidebar
        sidebar = ctk.CTkFrame(
            self,
            width=225,
            corner_radius=0,
            fg_color=BG_PANEL,
            border_width=1,
            border_color=BORDER_COLOR,
        )
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)

        ctk.CTkLabel(
            sidebar,
            text="Password Security",
            font=ctk.CTkFont(size=17, weight="bold"),
            text_color=TEXT_PRIMARY,
        ).pack(anchor="w", padx=20, pady=(24, 2))

        ctk.CTkLabel(
            sidebar,
            text="Applied Programming PW",
            font=ctk.CTkFont(size=12),
            text_color=TEXT_SECONDARY,
        ).pack(anchor="w", padx=20, pady=(0, 16))

        ctk.CTkFrame(sidebar, height=1, fg_color=BORDER_COLOR).pack(fill="x", padx=16, pady=(0, 14))

        # Main content container
        self.content = ctk.CTkFrame(self, fg_color="transparent")
        self.content.grid(row=0, column=1, sticky="nsew", padx=28, pady=26)
        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(0, weight=1)

        self.pages: dict[str, ctk.CTkFrame] = {
            "strength": StrengthVerifierPage(self.content),
            "password": PasswordGeneratorPage(self.content),
            "passphrase": PassphraseGeneratorPage(self.content),
            "2fa": TwoFactorPage(self.content),
            "breach": BreachCheckerPage(self.content),
        }

        self.nav_buttons: dict[str, ctk.CTkButton] = {}
        nav_items = [
            ("strength", "Strength Verifier"),
            ("password", "Password Generator"),
            ("passphrase", "Passphrase Generator"),
            ("2fa", "Two-Factor Auth (2FA)"),
            ("breach", "Breach Checker"),
        ]

        for key, label in nav_items:
            btn = ctk.CTkButton(
                sidebar,
                text=label,
                height=40,
                corner_radius=5,
                anchor="w",
                fg_color="transparent",
                hover_color=BG_SUBPANEL,
                text_color=TEXT_SECONDARY,
                font=ctk.CTkFont(size=13),
                command=lambda k=key: self.show_page(k),
            )
            btn.pack(fill="x", padx=14, pady=3)
            self.nav_buttons[key] = btn

        ctk.CTkLabel(
            sidebar,
            text="REST API: python main.py --api",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_MUTED,
        ).pack(side="bottom", anchor="w", padx=18, pady=16)

        self.show_page("strength")

    def show_page(self, key: str) -> None:
        """Display the selected feature page and highlight its sidebar button."""
        for page in self.pages.values():
            page.grid_forget()

        self.pages[key].grid(row=0, column=0, sticky="nsew")

        for btn_key, btn in self.nav_buttons.items():
            if btn_key == key:
                btn.configure(fg_color=ACCENT_GREEN, text_color=TEXT_PRIMARY, font=ctk.CTkFont(size=13, weight="bold"))
            else:
                btn.configure(fg_color="transparent", text_color=TEXT_SECONDARY, font=ctk.CTkFont(size=13, weight="normal"))


def run_gui() -> None:
    """Launch the CustomTkinter GUI application."""
    app = PasswordSecurityApp()
    app.mainloop()
