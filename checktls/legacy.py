"""English display labels for archived 2.6.0 data only."""

from __future__ import annotations

import re

from .assessment import issue_verdict


def translate_snapshot(report):
    """Translate saved 2.6.0 UI strings. Leave measurements, verdicts and raw diagnostics intact."""
    labels = {
        "HANDELN": "ACTION",
        "OFFEN": "UNKNOWN",
        "PLANEN": "PLAN",
        "nicht aufrufbar": "unavailable",
        "TLS · lokal testbar  ": "TLS · Local PQ groups  ",
        "keine bekannte PQ-Gruppe erkannt": "no supported PQ group found",
        "TLS · PQ-Signaturen  ": "TLS · PQ signatures  ",
        "keine erkannt": "none detected",
        "SSH · lokal testbar  ": "SSH · Local PQ exchanges  ",
        "kein bekanntes PQ-Verfahren erkannt": "no supported PQ exchange found",
        "SSH · PQ-Hostschlüssel  ": "SSH · PQ host keys  ",
        "Name nicht aufgelöst": "Name resolution failed",
        "DNS-Eintrag und Resolver prüfen.": "Check the DNS record and resolver.",
        "offen": "unknown",
        "Port nicht erreichbar": "Port unreachable",
        "Listener, Firewall und Netzweg prüfen.": "Check the listener, firewall, and network path.",
        "Zertifikat widerrufen": "Certificate revoked",
        "Zertifikat sofort ersetzen und Ursache klären.": "Replace the certificate immediately and investigate the cause.",
        "Zertifikat außerhalb der Gültigkeit": "Certificate outside its validity period",
        "Uhrzeit und Gültigkeit prüfen, Zertifikat ersetzen.": "Check the clock and validity dates. Replace the certificate if necessary.",
        "Zertifikatsprüfung fehlgeschlagen": "Certificate verification failed",
        "Namen, Zertifikatskette und lokale Vertrauensanker prüfen.": "Check the hostname, certificate chain, and local trust anchors.",
        "Basisverbindung fehlgeschlagen": "Baseline connection failed",
        "TLS-Dienst und Diagnose des Python-Clients prüfen.": "Check the TLS service and Python client diagnostics.",
        "Erneuerung und Auslieferung prüfen.": "Check certificate renewal and deployment.",
        "Nächste automatische Erneuerung prüfen.": "Check the next scheduled renewal.",
        "Zertifikat nicht ausgelesen": "Could not read certificate",
        "OpenSSL und Zertifikatsausgabe prüfen.": "Check OpenSSL and the certificate output.",
        "Widerrufsstatus offen": "Revocation status unknown",
        "Antwort der Zertifizierungsstelle und Erreichbarkeit der Sperrliste prüfen.": "Check the issuer response and access to the revocation list.",
        "Kein Widerruf gemeldet": "No revocation reported",
        "Ausgeschaltet": "Off",
        "Widerrufen": "Revoked",
        "Offen": "Unknown",
        "Widerruf": "Revocation",
        "Diagnose": "Diagnostic",
        "testssl.sh unvollständig": "Incomplete testssl.sh scan",
        "Lokale Installation und Zeitlimit prüfen.": "Check the local installation and timeout.",
        "Abwertungen von testssl.sh bearbeiten.": "Review testssl.sh grade deductions.",
        "Schwerer Befund von testssl.sh": "High-severity testssl.sh finding",
        "Betroffene TLS-Einstellung in den Details prüfen.": "Check the affected TLS setting in the details.",
        "Hinweise von testssl.sh": "Findings from testssl.sh",
        "Sicherheitsbefunde nach Schwere priorisieren.": "Address the most severe findings first.",
        "Einzelne Tests unvollständig": "Some checks incomplete",
        "Hinweise von testssl.sh prüfen.": "Review testssl.sh warnings.",
        "Hinweis": "Note",
        "Weitere Befunde": "More findings",
        "Siehe JSON oder --max-details erhöhen": "See JSON or increase --max-details",
        "Basisprüfung unvollständig": "Baseline incomplete",
        "Fehler der Basisprüfung in den Details nachlesen.": "Review the baseline errors in the details.",
        "Pfaddiagnose": "Path diagnostic",
        "P-256 bei einer Zertifizierungsstelle": "P-256 CA key in the verified path",
        "P-256 im mitgesendeten Ausstellerzertifikat": "P-256 issuer certificate sent by server",
        "Zertifikatskette prüfen. Für öffentliche Chrome-Pfade ab 15.03.2027 Ersatz ohne P-256 bei Ausstellern einplanen.": "Check the chain with your certificate authority. Plan a chain with no P-256 issuer keys.",
        "Server nutzt einen P-256-Schlüssel": "Server uses a P-256 key",
        "Neuen Serverschlüssel erzeugen, etwa P-384, Zertifikat neu ausstellen und ausrollen.": "Generate a new server key such as P-384, then reissue and deploy the certificate.",
        "Zertifikatspfad nur teilweise beurteilbar": "Certificate path only partially checked",
        "Für die vollständige lokale Pfadprüfung Python-Paket cryptography und Vertrauensanker prüfen.": "Check the Python cryptography package and local root certificates.",
        "SSH-Hostschlüssel nicht bestätigt": "SSH host key verification failed",
        "Fingerabdruck über einen unabhängigen Kanal mit known_hosts vergleichen.": "Verify the fingerprint over an independent channel and compare it with known_hosts.",
        "Prüfprogramm nicht nutzbar": "Test client unavailable",
        "Mit --check-tools den lokalen Client prüfen.": "Check the local client with --check-tools.",
        "Zeitlimit erreicht": "Connection timed out",
        "Netzweg prüfen und mit längerem --pqc-timeout wiederholen.": "Check the network path and retry with a longer --pqc-timeout.",
        "Standardverbindung fehlgeschlagen": "Default handshake failed",
        "Dienst, Port und Verfahren beider Seiten prüfen.": "Check the service, port, and algorithms on both ends.",
        "SSH-Identität ungeprüft": "SSH identity unverified",
        "Mit --pqc-known-hosts und einer geprüften known_hosts wiederholen.": "Retry with --pqc-known-hosts and a trusted known_hosts file.",
        "Serveridentität nicht bestätigt": "Server identity unverified",
        "Namen, Zertifikatskette und Vertrauensanker des Prüfclients prüfen.": "Check the hostname, chain, and root certificates trusted by this client.",
        "Hostschlüssel unabhängig prüfen und mit known_hosts vergleichen.": "Verify the host key independently and compare it with known_hosts.",
        "Ja": "Yes",
        "PQ belegt, Vorgabe ML-KEM offen": "PQ confirmed, ML-KEM unconfirmed",
        "ML-KEM zusätzlich ermöglichen und testen. Der alternative Austausch SNTRUP erfüllt die gewählte Vorgabe nicht.": "Enable and test ML-KEM. SNTRUP alone does not meet the selected policy.",
        "Identität beim PQ-Test unbestätigt": "Identity unverified on the PQ connection",
        "Zertifikat oder Hostschlüssel genau dieser Verbindung prüfen.": "Check the certificate or host key for that specific connection.",
        "Identität nur für anderes Verfahren bestätigt": "Identity verified only with another algorithm",
        "Identität erneut mit dem vorgeschriebenen Verfahren prüfen.": "Verify identity again using the required algorithm.",
        "PQ möglich, Standard bleibt klassisch": "PQ available, classical by default",
        "Reihenfolge der Gruppen auf Client und Server prüfen. Ziel ist ": "Check group preferences on both ends. Aim for ",
        "Angebot": "Offered",
        "Server nennt PQ, Verbindung unbelegt": "Server advertises PQ, handshake unconfirmed",
        "Angebot und lokale Fähigkeiten mit --check-tools vergleichen, dann erneut testen.": "Compare the offer with local capabilities using --check-tools, then retry.",
        "Prüfclient kann PQ nicht testen": "Local client cannot test PQ",
        "Mit --check-tools und ": "Use --check-tools and ",
        " einen geeigneten Client wählen.": " to select a suitable client.",
        "PQ-Test ohne belastbare Antwort": "Inconclusive PQ test",
        "Zeitlimit, Verbindungsfehler und lokale Unterstützung prüfen. Test wiederholen.": "Check timeouts, connectivity, and local support. Repeat the test.",
        "Kein Beleg": "Unproven",
        "Kein PQ-Austausch nachgewiesen": "No PQ exchange confirmed",
        "Am TLS-Endpunkt TLS 1.3 und die Gruppe X25519MLKEM768 prüfen.": "Check TLS 1.3 and the X25519MLKEM768 group on the TLS endpoint.",
        "OpenSSH-Version und KexAlgorithms für mlkem768x25519-sha256 prüfen.": "Check the OpenSSH version and KexAlgorithms for mlkem768x25519-sha256.",
        "Klassisch": "Classical",
        "Austausch nicht erkannt": "Unknown key exchange",
        "Ausgabe des Prüfclients in den Rohdaten prüfen.": "Check the raw test client output.",
        "Fehler": "Failed",
        "Geprüft": "Verified",
        "Ungeprüft": "Unverified",
        "Standard": "Default",
        "PQ bestätigt": "Confirmed PQ",
        "PQ mit Identitätsprüfung": "PQ with verified identity",
        "nicht belegt": "unproven",
        "nicht nachgewiesen": "unproven",
        "PQ-Signatur im Test": "PQ signature test",
        "Zeitüberschreitung": "Timeout",
        "Verbindung abgelehnt": "Connection refused",
        "Kein Netzweg": "No route to host",
        "Netz nicht erreichbar": "Network unreachable",
        "Zertifikat nicht bestätigt": "Certificate unverified",
        "Erzwungene PQ-Tests": "Forced PQ tests",
        "im Standard": "by default",
        "im Zusatztest bestätigt": "confirmed in a separate test",
        "nur angeboten": "advertised only",
        "P-256 · Austausch": "P-256 · Key exchange",
        "P-256 · bestätigt mit": "P-256 · Confirmed with",
        "P-256 · Hostschlüssel": "P-256 · Host key",
        "Hostangebot": "Host offer",
        "P-256-Hostschlüssel ": "P-256 host key ",
        "Neuen Hostschlüssel parallel ausrollen, Fingerabdruck verteilen und erst dann alten Schlüssel entfernen.": "Deploy the new host key alongside the old one. Distribute its fingerprint before retiring the old key.",
        "P-256 allein beim Austausch ": "Standalone P-256 key exchange ",
        "TLS-Gruppen": "TLS groups",
        " prüfen. Erst alternative Clients testen, dann reines P-256 ablösen.": " need review. Test client compatibility before retiring standalone P-256.",
        "Kein Fund": "None seen",
        "P-256-Test offen": "Inconclusive P-256 test",
        "Lokale Gruppenunterstützung und Prüflog kontrollieren.": "Check local group support and client diagnostics.",
        "Aus": "Off",
        "Teilweise": "Partial",
        "Gemischt": "Mixed",
        "Adressen liefern unterschiedliche Ergebnisse": "Results differ across addresses",
        "IPv4, IPv6 und alle Backends getrennt prüfen.": "Check IPv4, IPv6, and each backend separately.",
        "Basisprüfung nicht bestanden": "baseline failed",
        "PQ-Vorgabe nicht überall nachgewiesen": "PQ policy unconfirmed on one or more addresses",
        "mindestens ein Urteil ungleich OK": "at least one service requires attention",
        "ML-KEM oder SNTRUP": "ML-KEM or SNTRUP",
        "PQ-Vorgabe je geprüfter Adresse · ": "PQ policy per tested address · ",
        " erforderlich": " required",
        " nur berichten": " for information only",
        "Nur Basisprüfung · PQ und P-256 nicht getestet": "Baseline only · PQ and P-256 checks disabled",
        " · strenge Auswertung": " · strict mode",
        " · Rückgabecode simuliert": " · simulated exit code",
        "HANDELN = konkreter Befund. OFFEN = wichtige Messung fehlt. PLANEN = Konfiguration prüfen oder umstellen. OK gilt nur für den Prüfumfang.": "ACTION = address a finding. UNKNOWN = key evidence is missing. PLAN = schedule a review or change. OK covers only the checks performed.",
        "Rückgabecode 1 bei ": "Exit code 1 for ",
        "jedem offenen oder negativen Urteil und bei unvollständigem Zertifikatspfad.": "any status other than OK, including incomplete certificate paths.",
        "fehlgeschlagener Basisprüfung oder verfehlter Pflichtvorgabe. Weitere Befunde separat beachten.": "a failed baseline or unmet requirement. Review additional findings separately.",
        "PQ bezeichnet den Post-Quanten-Schlüsselaustausch. Ja erfordert eine erfolgreiche Verbindung. Kein Beleg gilt für die getesteten Verfahren.": "PQ means post-quantum key exchange. Yes requires a successful handshake. Unproven covers only the algorithms tested.",
        "Eine bestätigte Identität kann auf einer klassischen Signatur beruhen. Der PQ-Test beweist keine durchgehend quantensichere Verbindung.": "A verified identity can rely on a classical signature. The PQ test alone cannot establish full quantum resistance.",
        "P-256 · CA = Zertifizierungsstelle, Server bzw. Host = Signaturschlüssel, Standard = im normalen Austausch, Option = im Zusatztest, Hybrid = nur in Kombination bestätigt.": "P-256 · CA = certificate authority. Server or Host = signing key. Default = normal exchange. Option = separate test. Hybrid = confirmed only in combination.",
        "Kein Fund gilt nur für die geprüften Varianten. Ein offener Test belegt keine Schwachstelle.": "None seen covers only the variants tested. Missing evidence does not establish a vulnerability.",
        "ML-KEM ist das hier geforderte Post-Quanten-Verfahren. SNTRUP zählt bei SSH als PQ-Nachweis, erfüllt allein aber diese Vorgabe nicht.": "This policy requires ML-KEM. SNTRUP counts as a post-quantum exchange in SSH but alone cannot meet this policy.",
        "Der lokal ermittelte Zertifikatspfad kann von Chrome abweichen. Die für den 15.03.2027 angekündigte Chrome-Regel betrifft P-256 bei öffentlichen Zertifizierungsstellen. Private Vertrauensanker sind ausgenommen.": "Chrome may build a different path. Its planned March 15, 2027 change covers P-256 CA keys in chains to the Chrome Root Store. Locally trusted private roots are outside that change.",
        "SSH läuft mit -F /dev/null ohne persönliche Konfiguration. Die Prüfung sendet keine Anmeldedaten und kann im Serverlog erscheinen.": "SSH uses -F /dev/null to ignore personal configuration. These checks send no login credentials and may appear in server logs.",
        "Die separate Prüfung des Zertifikatspfads benötigt das optionale Python-Paket cryptography ab Version 42 und passende Stammzertifikate.": "Independent path validation requires the optional Python cryptography package (version 42 or later) and appropriate trusted root certificates.",
        "Bei den Algorithmustests wurde je Ziel nur die erste aufgelöste Adresse geprüft.": "Only the first resolved address per service was selected for algorithm checks.",
        "Die Basisprüfung mit Ablauf-, Widerrufs- und testssl.sh-Befunden ist ausgeschaltet.": "Baseline checks for expiration, revocation, and testssl.sh findings are disabled.",
        "Simulierte Befunde · keine Netzwerkverbindung": "Synthetic data · no network connections",
    }
    fragments = (
        "TLS · lokal testbar  ",
        "keine bekannte PQ-Gruppe erkannt",
        "TLS · PQ-Signaturen  ",
        "keine erkannt",
        "SSH · lokal testbar  ",
        "kein bekanntes PQ-Verfahren erkannt",
        "SSH · PQ-Hostschlüssel  ",
        "Reihenfolge der Gruppen auf Client und Server prüfen. Ziel ist ",
        "Mit --check-tools und ",
        " einen geeigneten Client wählen.",
        "im Zusatztest bestätigt",
        "nur angeboten",
        "im Standard",
        "P-256-Hostschlüssel ",
        "P-256 allein beim Austausch ",
        "TLS-Gruppen",
        " prüfen. Erst alternative Clients testen, dann reines P-256 ablösen.",
        "ML-KEM oder SNTRUP",
        "PQ-Vorgabe je geprüfter Adresse · ",
        " erforderlich",
        " nur berichten",
        "Nur Basisprüfung · PQ und P-256 nicht getestet",
        " · strenge Auswertung",
        " · Rückgabecode simuliert",
        "Rückgabecode 1 bei ",
        "jedem offenen oder negativen Urteil und bei unvollständigem Zertifikatspfad.",
        "fehlgeschlagener Basisprüfung oder verfehlter Pflichtvorgabe. Weitere Befunde separat beachten.",
    )

    def phrase(text):
        if text in labels:
            return labels[text]
        for key in fragments:
            text = text.replace(key, labels[key])
        text = re.sub(
            r"^Zertifikat läuft in (\d+) Tagen ab$", r"Certificate expires in \1 days", text
        )
        text = re.sub(r"^Note (\S+) unter (\S+)$", r"Grade \1 below \2", text)
        return text

    def cell(text):
        return "+".join(labels.get(part, part) for part in text.split("+"))

    report["policy"] = phrase(report["policy"])
    for key in ("exit_reasons", "notes"):
        report[key] = [phrase(text) for text in report[key]]
    report["clients"] = [
        phrase(text)
        if text.startswith(("TLS ·", "SSH ·", "Simulierte Befunde"))
        else text.replace("Basisprüfung · Python ", "Baseline · Python ", 1).replace(
            " · nicht aufrufbar", " · unavailable"
        )
        for text in report["clients"]
    ]
    for service in report["services"]:
        for key in ("status", "possible", "standard", "identity", "p256"):
            service[key] = cell(service[key])
        for finding in service["issues"]:
            for key in ("title", "action"):
                finding[key] = phrase(finding[key])
        service["action"] = issue_verdict(service["issues"])[1]
        for pair in service["baseline"]:
            pair[0] = labels.get(pair[0], pair[0])
            if pair[0] in ("Revocation", "More findings"):
                pair[1] = labels.get(pair[1], pair[1])
        for detail in service["details"]:
            for key in ("possible", "standard", "identity", "p256"):
                detail[key] = [cell(detail[key][0]), detail[key][1]]
            for pair in detail["fields"]:
                pair[0] = labels.get(pair[0], pair[0])
                if pair[0] in (
                    "P-256 · Key exchange",
                    "P-256 · Host key",
                    "Confirmed PQ",
                    "PQ with verified identity",
                    "Diagnostic",
                ):
                    pair[1] = labels.get(pair[1], pair[1])
                elif pair[0] == "PQ signature test":
                    pair[1] = pair[1].replace(
                        " · Vertrauenskette separat bewerten", " · check the trust chain separately"
                    )
                elif pair[0] == "Forced PQ tests":
                    pair[1] = re.sub(r"^(\d+/\d+) erfolgreich", r"\1 succeeded", pair[1])
