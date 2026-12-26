"""Generate a realistic flawed international corporate PSSI PDF for testing SecurAudit AI.

Creates `data/sample_docs/sample_pssi_flawed.pdf` representing the Information Security
Policy (PSSI) of a fictional international enterprise ("NovaFinTech Global S.A.")
containing 5+ deliberate critical cybersecurity and data privacy flaws across
international standards (ISO 27001:2022, RGPD, and NIST CSF 2.0).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

from fpdf import FPDF

DEFAULT_OUTPUT_PATH = Path(__file__).resolve().parent / "sample_pssi_flawed.pdf"


def _latin1(text: str) -> str:
    """Ensure clean Latin-1 encoding for core PDF fonts with French accents."""
    replacements = {
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2013": "-",
        "\u2014": "-",
        "\u2026": "...",
        "\u2022": "-",
        "\u0153": "oe",
        "\u0152": "OE",
        "\u20ac": "EUR",
    }
    out = text
    for src, dst in replacements.items():
        out = out.replace(src, dst)
    return out.encode("latin-1", errors="replace").decode("latin-1")


class _SamplePSSIPDF(FPDF):
    """Corporate-style PDF layout for the fictional flawed international PSSI."""

    def header(self) -> None:
        self.set_font("Helvetica", "B", 8.5)
        self.set_text_color(100, 116, 139)
        self.cell(
            0,
            6,
            _latin1(
                "NOVAFINTECH GLOBAL S.A. - Politique de Sécurité des Systèmes d'Information (PSSI v1.2)"
            ),
            align="L",
            new_x="LMARGIN",
            new_y="NEXT",
        )
        self.set_draw_color(203, 213, 225)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(4)

    def footer(self) -> None:
        self.set_y(-14)
        self.set_draw_color(203, 213, 225)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(2)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 116, 139)
        self.cell(
            130,
            5,
            _latin1("Usage Interne - NovaFinTech Global S.A. (Opérations Internationales)"),
            align="L",
        )
        self.cell(0, 5, f"Page {self.page_no()} / {{nb}}", align="R")

    def add_section_title(self, title: str) -> None:
        self.ln(2)
        self.set_font("Helvetica", "B", 12)
        self.set_text_color(15, 23, 42)
        self.cell(0, 7, _latin1(title), new_x="LMARGIN", new_y="NEXT")
        self.set_draw_color(14, 116, 144)
        self.line(10, self.get_y(), 95, self.get_y())
        self.ln(3)

    def add_paragraph(self, text: str) -> None:
        self.set_font("Helvetica", "", 10)
        self.set_text_color(30, 41, 59)
        self.multi_cell(0, 5.5, _latin1(text))
        self.ln(2.5)


def generate_sample_pssi_pdf(output_path: Optional[Path | str] = None) -> Path:
    """Create the flawed sample international PSSI PDF and return its file path."""
    target_path = Path(output_path) if output_path else DEFAULT_OUTPUT_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)

    pdf = _SamplePSSIPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.alias_nb_pages()

    # ---------------- PAGE 1: GOUVERNANCE & CONTROLE D'ACCES ----------------
    pdf.add_page()
    pdf.set_fill_color(15, 23, 42)
    pdf.rect(10, 22, 190, 28, style="F")
    pdf.set_xy(15, 26)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(
        0,
        8,
        _latin1("POLITIQUE DE SÉCURITÉ DES SYSTÈMES D'INFORMATION"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_x(15)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(203, 213, 225)
    pdf.cell(
        0,
        6,
        _latin1(
            "NovaFinTech Global S.A. - Version 1.2 - Approuvée par la Direction Générale (Janvier 2026)"
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_y(56)

    pdf.add_section_title("1. Objet, Périmètre et Gouvernance")
    pdf.add_paragraph(
        "La présente Politique de Sécurité des Systèmes d'Information (PSSI) définit les règles applicables "
        "à l'ensemble des collaborateurs, filiales, prestataires et systèmes informatiques de NovaFinTech "
        "Global S.A., groupe international de services financiers numériques opérant en Europe et à "
        "l'international. Cette politique est officiellement validée par la Direction Générale et fait l'objet "
        "d'une révision annuelle pilotée par le Responsable Informatique."
    )
    pdf.add_paragraph(
        "Un programme de sensibilisation à la cybersécurité (reconnaissance des e-mails de phishing et bonnes "
        "pratiques d'hygiène numérique) est dispensé à chaque nouvel employé lors de son intégration et renouvelé "
        "une fois par an avec suivi de participation."
    )

    pdf.add_section_title("2. Gestion des Comptes Utilisateurs et Contrôle d'Accès")
    pdf.add_paragraph(
        "Chaque employé reçoit un identifiant individuel lors de son arrivée sur validation de son manager. "
        "Toutefois, afin de faciliter la continuité de service au sein du centre d'assistance et de l'équipe "
        "d'administration bases de données, plusieurs comptes génériques partagés (notamment 'admin_db' et "
        "'support_client') sont utilisés simultanément par les équipes sans journalisation nominative des actions."
    )
    pdf.add_paragraph(
        "Aucune revue périodique des droits d'accès n'est planifiée et la désactivation des comptes des "
        "collaborateurs quittant l'entreprise est réalisée manuellement lorsque le service IT en est informé."
    )

    # ---------------- PAGE 2: AUTHENTIFICATION & CRYPTOGRAPHIE (FAILLES 1 & 2) ----------------
    pdf.add_page()
    pdf.add_section_title("3. Politique d'Authentification et Mots de Passe")
    pdf.add_paragraph(
        "Pour des raisons de simplicité et afin d'éviter la surcharge du support technique, les mots de passe "
        "utilisateurs doivent comporter au minimum 6 caractères alphanumériques, sans obligation de caractères "
        "spéciaux ni d'expiration périodique. Les utilisateurs sont autorisés à réutiliser leur mot de passe "
        "habituel sur les différents portails internes."
    )
    pdf.add_paragraph(
        "L'authentification multifacteur (MFA) n'est pas déployée dans l'entreprise, y compris pour les accès "
        "VPN distants, la messagerie cloud et les comptes administrateurs à privilèges. La Direction IT estime "
        "que le couple identifiant/mot de passe est suffisant et que la MFA ralentirait le travail quotidien."
    )

    pdf.add_section_title("4. Cryptographie et Protection des Secrets")
    pdf.add_paragraph(
        "Dans les applications métiers et le portail client, les mots de passe des utilisateurs et clients sont "
        "stockés dans la base de données PostgreSQL sous forme d'empreintes calculées avec l'algorithme MD5 "
        "sans sel cryptographique, pour assurer la compatibilité avec l'ancien ERP déployé en 2014."
    )
    pdf.add_paragraph(
        "Les communications externes utilisent HTTPS avec support maintenu de TLS 1.0 et TLS 1.1 pour "
        "les anciens navigateurs partenaires. Les flux internes entre les serveurs applicatifs et la base de "
        "données transitent en clair (HTTP non chiffré). Aucune politique formalisée de gestion et de rotation "
        "des clés cryptographiques n'est actuellement documentée."
    )

    # ---------------- PAGE 3: SAUVEGARDES, MALWARE & GESTION DES INCIDENTS (FAILLE 3) ----------------
    pdf.add_page()
    pdf.add_section_title("5. Protection des Postes, Vulnérabilités et Sauvegardes")
    pdf.add_paragraph(
        "Tous les postes de travail Windows et serveurs de production disposent d'une solution antivirus "
        "commerciale mise à jour automatiquement chaque jour et supervisée depuis une console centrale. "
        "Les mises à jour critiques du système d'exploitation sont appliquées trimestriellement lors des "
        "fenêtres de maintenance, sans processus formel de veille CVE ni de scans de vulnérabilités réguliers."
    )
    pdf.add_paragraph(
        "Une sauvegarde quotidienne incrémentale de la base de données principale est exécutée chaque nuit à 02h00 "
        "sur un disque réseau NAS situé dans la même salle serveur. Les sauvegardes ne sont pas chiffrées, "
        "il n'existe pas de copie hors site ni immuable (règle 3-2-1 non appliquée) et aucun test complet "
        "de restauration ni exercice de Plan de Reprise d'Activité (PRA) n'a été mené depuis 3 ans."
    )

    pdf.add_section_title("6. Gestion des Incidents et Violations de Données")
    pdf.add_paragraph(
        "En cas d'anomalie technique ou de soupçon d'intrusion, les collaborateurs doivent envoyer un simple "
        "e-mail à l'équipe informatique. L'entreprise ne dispose d'aucune procédure formelle de réponse aux "
        "incidents de sécurité, d'aucune cellule de crise définie, ni de système SIEM de centralisation des logs."
    )
    pdf.add_paragraph(
        "Il n'existe aucune procédure de notification en cas de fuite ou violation de données personnelles. "
        "Les incidents de confidentialité sont résolus strictement en interne afin de préserver la réputation "
        "de l'entreprise ; aucune notification sous 72 heures auprès des autorités de contrôle compétentes "
        "ni information des clients concernés n'est prévue dans la politique actuelle."
    )

    # ---------------- PAGE 4: DONNEES PERSONNELLES, CONSERVATION & TIERS (FAILLES 4 & 5) ----------------
    pdf.add_page()
    pdf.add_section_title("7. Protection des Données Personnelles et Durée de Conservation")
    pdf.add_paragraph(
        "NovaFinTech Global collecte les données d'identité, coordonnées bancaires, historiques de "
        "transactions et justificatifs d'identité (Passeport / Pièce d'identité) de ses clients particuliers "
        "et professionnels internationaux. La société n'a pas encore désigné de Délégué à la Protection des "
        "Données (DPO) et ne tient pas de registre des activités de traitement."
    )
    pdf.add_paragraph(
        "Conformément à la pratique historique du département commercial, l'ensemble des données personnelles "
        "clients (y compris les pièces d'identité et profils comportementaux) sont conservées en base active "
        "pendant une durée forfaitaire de 20 ans après la clôture du compte client, sans mécanisme "
        "d'anonymisation ni de purge automatique, afin de pouvoir exploiter ces archives pour de futures "
        "campagnes marketing et analyses statistiques."
    )
    pdf.add_paragraph(
        "Les formulaires d'inscription en ligne ne comportent pas de case de consentement explicite distincte "
        "et n'informent pas les clients des modalités d'exercice de leurs droits d'accès, de rectification, "
        "d'opposition ou d'effacement (droit à l'oubli)."
    )

    pdf.add_section_title("8. Sous-traitance, Chaîne d'Approvisionnement Cloud et Transferts Internationaux")
    pdf.add_paragraph(
        "Pour réduire les coûts d'infrastructure, la base de données clients et les copies analytiques sont "
        "hébergées chez un prestataire cloud tiers hors Union Européenne et partagées avec une agence marketing "
        "externe sans qu'aucun contrat de sous-traitance encadrant la protection des données (Data Processing "
        "Agreement - DPA) ni clauses contractuelles types (SCC) n'aient été signés."
    )
    pdf.add_paragraph(
        "Aucune évaluation préalable des risques cybersécurité des fournisseurs critiques (Supply Chain Risk "
        "Management) ni audit de sécurité des sous-traitants n'est réalisé avant ou après le partage des données "
        "financières et personnelles des clients."
    )

    pdf.output(str(target_path))
    return target_path


if __name__ == "__main__":
    generated = generate_sample_pssi_pdf()
    print(f"PDF de démonstration international généré avec succès : {generated}")
    sys.exit(0)
