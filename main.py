import os
import re
import base64
import math

from pypdf import PdfReader

try:
    import pytesseract
    from PIL import Image
except ImportError:
    pytesseract = None
    Image = None

risk_score = 0
findings = []


def reset_risk_engine():
    global risk_score, findings

    risk_score = 0
    findings = []

def add_finding(
    message,
    points=0,
    severity="INFO",
    source="Unknown",
    confidence=None,
    category=None,
    evidence=None
):
    global risk_score, findings

    # Determine severity from risk points
    if points >= 5:
        severity = "CRITICAL"
    elif points >= 4:
        severity = "HIGH"
    elif points >= 2:
        severity = "WARNING"
    elif points == 1:
        severity = "NOTICE"
    else:
        severity = "INFO"

    # Determine confidence automatically
    if confidence is None:
        if points >= 4:
            confidence = "HIGH"
        elif points >= 2:
            confidence = "MEDIUM"
        else:
            confidence = "LOW"

    # Determine category automatically
    if category is None:

        if "PDF Structure" in source:
            category = "PDF Structure"

        elif "Encryption" in source:
            category = "Encryption"

        elif "Metadata" in source:
            category = "Metadata"

        elif "Text" in source:
            category = "Text Analysis"

        elif "Image" in source:
            category = "Image Analysis"

        elif "OCR" in source:
            category = "OCR"

        elif "Steganography" in source:
            category = "Steganography"

        else:
            category = "General"

    # Default evidence
    if evidence is None:
        evidence = message

    # Add only actual risk points to the global score
    risk_score += points

    # Store complete finding
    findings.append({
        "message": message,
        "points": points,
        "severity": severity,
        "source": source,
        "confidence": confidence,
        "category": category,
        "evidence": evidence
    })


def get_risk_level():
    if risk_score >= 8:
        return "HIGH"
    elif risk_score >= 4:
        return "MEDIUM"
    else:
        return "LOW"


def get_risk_description():
    if risk_score >= 8:
        return (
            "Multiple suspicious indicators were detected. "
            "The file should be investigated further."
        )

    elif risk_score >= 4:
        return (
            "Some suspicious indicators were detected. "
            "Additional analysis is recommended."
        )

    else:
        return (
            "No major suspicious indicators were detected "
            "by the current analysis."
        )

def show_security_report():
    print("\n================================")
    print("DIGITAL GHOST SECURITY REPORT")
    print("================================")

    print("\nRisk Score:", risk_score)
    print("Risk Level:", get_risk_level())

    print("\nRISK DESCRIPTION")
    print("----------------")

    print(get_risk_description())

    print("\nFINDINGS")
    print("--------")

    if not findings:
        print("No findings recorded.")

    else:
        for number, finding in enumerate(
            findings,
            start=1
        ):
            print(
                f"\n{number}. "
                f"[{finding['severity']}] "
                f"{finding['message']}"
            )

            print(
                "   Points:",
                finding["points"]
            )

            print(
                "   Confidence:",
                finding.get(
                    "confidence",
                    "LOW"
                )
            )

            print(
                "   Category:",
                finding.get(
                    "category",
                    "General"
                )
            )

            print(
                "   Source:",
                finding.get(
                    "source",
                    "Unknown"
                )
            )

            print(
                "   Evidence:",
                finding.get(
                    "evidence",
                    finding["message"]
                )
            )

    print("\nRISK BREAKDOWN")
    print("--------------")

    critical_count = sum(
        1
        for finding in findings
        if finding["severity"] == "CRITICAL"
    )

    high_count = sum(
        1
        for finding in findings
        if finding["severity"] == "HIGH"
    )

    warning_count = sum(
        1
        for finding in findings
        if finding["severity"] == "WARNING"
    )

    notice_count = sum(
        1
        for finding in findings
        if finding["severity"] == "NOTICE"
    )

    info_count = sum(
        1
        for finding in findings
        if finding["severity"] == "INFO"
    )

    print("CRITICAL findings:", critical_count)
    print("HIGH findings:", high_count)
    print("WARNING findings:", warning_count)
    print("NOTICE findings:", notice_count)
    print("INFO findings:", info_count)

    print("\nCATEGORY BREAKDOWN")
    print("------------------")

    categories = {}

    for finding in findings:

        category = finding.get(
            "category",
            "General"
        )

        if category not in categories:
            categories[category] = 0

        categories[category] += 1

    if categories:

        for category, count in categories.items():
            print(
                f"{category}: {count}"
            )

    else:
        print(
            "No categories recorded."
        )

    print("\nFINAL ASSESSMENT")
    print("----------------")

    if risk_score >= 10:

        print(
            "Multiple high-risk indicators were detected."
        )

        print(
            "The file requires detailed investigation."
        )

    elif risk_score >= 5:

        print(
            "Several suspicious indicators were detected."
        )

        print(
            "Additional security analysis is recommended."
        )

    elif risk_score >= 2:

        print(
            "Some potentially suspicious indicators were detected."
        )

        print(
            "Further investigation may be useful."
        )

    else:

        print(
            "No major suspicious indicators were detected."
        )

        print(
            "The file appears low-risk based on the current analysis."
        )


def setup_tesseract():
    if pytesseract is None:
        return

    possible_paths = [
        r"C:\Program Files\Tesseract-OCR\tesseract.exe",
        r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"
    ]

    for path in possible_paths:
        if os.path.exists(path):
            pytesseract.pytesseract.tesseract_cmd = path
            return


def analyze_text(text):
    print("\nTEXT ANALYSIS")
    print("-------------")

    if not text:
        print("No text detected.")
        return

    urls = re.findall(
        r"https?://[^\s]+",
        text
    )

    emails = re.findall(
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        text
    )

    base64_candidates = re.findall(
        r"\b[A-Za-z0-9+/]{20,}={0,2}\b",
        text
    )

    print("Text length:", len(text))
    print("URLs found:", len(urls))
    print("Emails found:", len(emails))
    print("Base64 candidates:", len(base64_candidates))

    if urls:
        for url in urls:
            print("-", url)

        add_finding(
            "URL detected in extracted text.",
            2,
            "WARNING"
        )
    else:
        add_finding(
            "No URLs detected in extracted text.",
            0,
            "INFO","Text Analysis"
        )

    if emails:
        for email in emails:
            print("-", email)

        add_finding(
            "Email address detected in extracted text.",
            1,
            "INFO"
        )
    else:
        add_finding(
            "No email addresses detected.",
            0,
            "INFO","Text Analysis"
        )

    if base64_candidates:
        print("\nPossible Base64 strings:")

        for value in base64_candidates[:5]:
            print("-", value[:80])

        add_finding(
            "Possible Base64-encoded text detected.",
            2,
            "WARNING"
        )
    else:
        add_finding(
            "No Base64 candidates detected.",
            0,
            "INFO","Text Analysis"
        )

    encryption_words = [
        "encrypted",
        "cipher",
        "ciphertext",
        "password",
        "decrypt",
        "encryption",
        "aes",
        "rsa"
    ]

    lower_text = text.lower()

    found_encryption_words = [
        word
        for word in encryption_words
        if word in lower_text
    ]

    if found_encryption_words:
        print(
            "Possible encryption-related text:",
            ", ".join(found_encryption_words)
        )

        add_finding(
            "Encryption-related keywords detected.",
            2,
            "WARNING"
        )
    else:
        add_finding(
            "No obvious encryption keywords detected.",
            0,
            "INFO","Text Analysis"
        )


def analyze_image_metadata(image):
    print("\nIMAGE METADATA")
    print("--------------")

    print("Format:", image.format)
    print("Size:", image.size)
    print("Mode:", image.mode)

    metadata = image.getexif()

    if metadata:
        print(
            "EXIF metadata entries:",
            len(metadata)
        )

        add_finding(
            "EXIF metadata detected.",
            0,
            "INFO"
        )
    else:
        print("EXIF metadata: None found")

        add_finding(
            "No EXIF metadata detected.",
            0,
            "INFO"
        )


def analyze_file_structure(image_path):
    print("\nFILE STRUCTURE ANALYSIS")
    print("-----------------------")

    try:
        file_size = os.path.getsize(image_path)

        print(
            "File size:",
            file_size,
            "bytes"
        )

        with open(image_path, "rb") as file:
            data = file.read()

        if data.startswith(b"\xff\xd8"):
            print("File type detected: JPEG")

            end_position = data.rfind(b"\xff\xd9")

            if end_position == -1:
                print("JPEG end marker not found.")

                add_finding(
                    "JPEG end marker was not found.",
                    3,
                    "WARNING"
                )

                return

            image_end = end_position + 2
            trailing_bytes = file_size - image_end

            print(
                "JPEG end position:",
                image_end
            )

            print(
                "Trailing bytes:",
                trailing_bytes
            )

            if trailing_bytes > 0:
                print(
                    "Structural indicator: data exists "
                    "after JPEG end marker."
                )

                print(
                    "This is not proof of hidden data."
                )

                add_finding(
                    "Data exists after the JPEG end marker.",
                    4,
                    "WARNING"
                )

            else:
                print(
                    "No trailing data found after JPEG "
                    "end marker."
                )

                add_finding(
                    "No trailing data found after JPEG end marker.",
                    0,
                    "INFO"
                )

        elif data.startswith(
            b"\x89PNG\r\n\x1a\n"
        ):
            print("File type detected: PNG")

            position = 8
            iend_end = None

            while position + 8 <= len(data):

                chunk_length = int.from_bytes(
                    data[position:position + 4],
                    byteorder="big"
                )

                chunk_type = data[
                    position + 4:position + 8
                ]

                chunk_end = (
                    position +
                    12 +
                    chunk_length
                )

                if chunk_type == b"IEND":
                    iend_end = chunk_end
                    break

                position = chunk_end

            if iend_end is not None:
                trailing_bytes = (
                    file_size - iend_end
                )

                print(
                    "PNG IEND position:",
                    iend_end
                )

                print(
                    "Trailing bytes:",
                    trailing_bytes
                )

                if trailing_bytes > 0:
                    print(
                        "Structural indicator: data exists "
                        "after PNG IEND."
                    )

                    print(
                        "This is not proof of hidden data."
                    )

                    add_finding(
                        "Data exists after the PNG IEND chunk.",
                        4,
                        "WARNING"
                    )

                else:
                    print(
                        "No trailing data found after PNG IEND."
                    )

                    add_finding(
                        "No trailing data found after PNG IEND.",
                        0,
                        "INFO"
                    )

            else:
                print("PNG IEND chunk not found.")

                add_finding(
                    "PNG IEND chunk was not found.",
                    3,
                    "WARNING"
                )

        else:
            print("Unknown image structure.")

            add_finding(
                "Unknown image file structure.",
                2,
                "WARNING"
            )

    except Exception as error:
        print(
            "File structure analysis error:",
            error
        )

        add_finding(
            "File structure analysis failed.",
            2,
            "WARNING"
        )


def analyze_jpeg_markers(image_path):
    print("\nJPEG MARKER ANALYSIS")
    print("--------------------")

    try:
        with open(image_path, "rb") as file:
            data = file.read()

        if not data.startswith(b"\xff\xd8"):
            print("Not a valid JPEG file.")
            return

        marker_names = {
            0xC0: "SOF0",
            0xC1: "SOF1",
            0xC2: "SOF2",
            0xC4: "DHT",
            0xDB: "DQT",
            0xDD: "DRI",
            0xDA: "SOS",
            0xD9: "EOI"
        }

        position = 2
        marker_count = 0

        while position < len(data) - 1:

            if data[position] != 0xFF:
                position += 1
                continue

            marker = data[position + 1]

            if marker == 0x00:
                position += 2
                continue

            marker_name = marker_names.get(
                marker,
                f"0xFF{marker:02X}"
            )

            print(
                "Marker:",
                marker_name,
                "| Position:",
                position
            )

            marker_count += 1

            if marker == 0xD9:
                break

            if marker == 0xDA:
                print(
                    "Start of JPEG image data reached."
                )
                break

            if marker in range(0xD0, 0xD8):
                position += 2
                continue

            if position + 4 > len(data):
                break

            segment_length = int.from_bytes(
                data[
                    position + 2:
                    position + 4
                ],
                byteorder="big"
            )

            if segment_length < 2:
                break

            position += (
                2 + segment_length
            )

        print(
            "JPEG markers analyzed:",
            marker_count
        )

        add_finding(
            "JPEG structural markers analyzed.",
            0,
            "INFO"
        )

    except Exception as error:
        print(
            "JPEG marker analysis error:",
            error
        )


def analyze_steganography(image):
    print("\nSTEGANOGRAPHY ANALYSIS")
    print("----------------------")

    try:
        pixels = list(
            image.convert("RGB").getdata()
        )

        total_pixels = len(pixels)

        if total_pixels == 0:
            print("No pixels found.")
            return

        unique_pixels = len(
            set(pixels)
        )

        uniqueness_ratio = (
            unique_pixels /
            total_pixels
        )

        print(
            "Unique pixel ratio:",
            round(
                uniqueness_ratio,
                4
            )
        )

        lsb_zero = 0
        lsb_one = 0

        red_sum = 0
        green_sum = 0
        blue_sum = 0

        for red, green, blue in pixels:

            red_sum += red
            green_sum += green
            blue_sum += blue

            lsb_zero += (
                (red & 1) == 0
            )

            lsb_zero += (
                (green & 1) == 0
            )

            lsb_zero += (
                (blue & 1) == 0
            )

            lsb_one += (
                (red & 1) == 1
            )

            lsb_one += (
                (green & 1) == 1
            )

            lsb_one += (
                (blue & 1) == 1
            )

        total_lsb = (
            lsb_zero +
            lsb_one
        )

        if total_lsb > 0:
            lsb_one_ratio = (
                lsb_one /
                total_lsb
            )
        else:
            lsb_one_ratio = 0

        print(
            "LSB 1 ratio:",
            round(
                lsb_one_ratio,
                4
            )
        )

        print(
            "Average red:",
            round(
                red_sum / total_pixels,
                2
            )
        )

        print(
            "Average green:",
            round(
                green_sum / total_pixels,
                2
            )
        )

        print(
            "Average blue:",
            round(
                blue_sum / total_pixels,
                2
            )
        )

        print(
            "Note: These are statistical indicators only."
        )

        print(
            "They do not prove that steganography "
            "is present."
        )

        add_finding(
            "Basic steganography statistics analyzed.",
            0,
            "INFO"
        )

    except Exception as error:
        print(
            "Steganography analysis error:",
            error
        )


def scan_image(image_path):
    reset_risk_engine()

    print("\n================================")
    print("DIGITAL GHOST IMAGE SCAN")
    print("================================")

    try:
        image = Image.open(image_path)

        print(
            "\nImage loaded successfully."
        )

        print(
            "File:",
            image_path
        )

        print(
            "Image format:",
            image.format
        )

        print(
            "Image size:",
            image.size
        )

        if pytesseract is not None:

            print("\nOCR ANALYSIS")
            print("------------")

            try:
                text = pytesseract.image_to_string(
                    image
                )

                if text.strip():
                    print(
                        "OCR text:"
                    )

                    print(
                        text.strip()
                    )
                else:
                    print(
                        "No readable text detected."
                    )

                analyze_text(text)

            except Exception as error:
                print(
                    "OCR error:",
                    error
                )

                add_finding(
                    "OCR analysis failed.",
                    1,
                    "WARNING"
                )

        else:
            print(
                "pytesseract is not available."
            )

            add_finding(
                "OCR engine is unavailable.",
                1,
                "WARNING"
            )

        analyze_image_metadata(image)

        analyze_file_structure(
            image_path
        )

        analyze_jpeg_markers(
            image_path
        )

        analyze_steganography(
            image
        )

        show_security_report()

        print("\n================================")
        print("IMAGE SCAN COMPLETE")
        print("================================")

    except Exception as error:
        print(
            "Image scan error:",
            error
        )

def analyze_pdf_structure(pdf_path):
    print("\nPDF DEEP STRUCTURE ANALYSIS")
    print("---------------------------")

    source = "PDF Structure Analysis"

    try:
        with open(pdf_path, "rb") as file:
            data = file.read()

        file_size = len(data)

        print("File size:", file_size, "bytes")

        if not data.startswith(b"%PDF-"):
            print("Warning: PDF header not found.")

            add_finding(
                "PDF header signature was not detected.",
                3,
                source=source,
                confidence="HIGH",
                category="PDF Structure"
            )

            return

        pdf_version = data[5:8].decode(
            errors="ignore"
        )

        print("PDF version:", pdf_version)

        object_count = len(
            re.findall(
                rb"\b\d+\s+\d+\s+obj\b",
                data
            )
        )

        endobject_count = len(
            re.findall(
                rb"\bendobj\b",
                data
            )
        )

        stream_count = len(
            re.findall(
                rb"\bstream\b",
                data
            )
        )

        endstream_count = len(
            re.findall(
                rb"\bendstream\b",
                data
            )
        )

        xref_count = data.count(b"xref")
        trailer_count = data.count(b"trailer")
        startxref_count = data.count(b"startxref")
        eof_count = data.count(b"%%EOF")

        prev_count = data.count(b"/Prev")

        print("PDF objects:", object_count)
        print("PDF endobj markers:", endobject_count)
        print("PDF streams:", stream_count)
        print("PDF endstream markers:", endstream_count)
        print("PDF xref indicators:", xref_count)
        print("PDF trailer indicators:", trailer_count)
        print("PDF startxref indicators:", startxref_count)
        print("PDF EOF markers:", eof_count)
        print("PDF previous xref references:", prev_count)

        if object_count != endobject_count:

            print(
                "Object/endobj count mismatch detected."
            )

            add_finding(
                "PDF object and endobj counts do not match.",
                2,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure",
                evidence=(
                    f"Objects: {object_count}, "
                    f"endobj markers: {endobject_count}"
                )
            )

        else:

            add_finding(
                "PDF object structure appears internally consistent.",
                0,
                source=source,
                confidence="LOW",
                category="PDF Structure"
            )

        if stream_count != endstream_count:

            print(
                "Stream/endstream count mismatch detected."
            )

            add_finding(
                "PDF stream and endstream counts do not match.",
                2,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure",
                evidence=(
                    f"Streams: {stream_count}, "
                    f"endstream markers: {endstream_count}"
                )
            )

        else:

            add_finding(
                "PDF stream structure appears consistent.",
                0,
                source=source,
                confidence="LOW",
                category="PDF Structure"
            )

        if eof_count == 0:

            print(
                "PDF EOF marker not found."
            )

            add_finding(
                "PDF EOF marker was not detected.",
                2,
                source=source,
                confidence="HIGH",
                category="PDF Structure"
            )

        elif eof_count > 1:

            print(
                "Multiple PDF EOF markers detected."
            )

            add_finding(
                "Multiple PDF EOF markers were detected.",
                1,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure",
                evidence=f"EOF markers: {eof_count}"
            )

        else:

            add_finding(
                "PDF EOF marker detected.",
                0,
                source=source,
                confidence="LOW",
                category="PDF Structure"
            )

        if startxref_count == 0:

            print(
                "No startxref marker detected."
            )

            add_finding(
                "PDF startxref marker was not detected.",
                2,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure"
            )

        else:

            add_finding(
                "PDF startxref structure detected.",
                0,
                source=source,
                confidence="LOW",
                category="PDF Structure"
            )

        if prev_count > 0:

            print(
                "Incremental update indicators detected:",
                prev_count
            )

            add_finding(
                "PDF contains previous-xref references.",
                1,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure",
                evidence=(
                    f"/Prev references: {prev_count}"
                )
            )

        javascript_count = (
            data.count(b"/JavaScript") +
            data.count(b"/JS")
        )

        embedded_file_count = (
            data.count(b"/EmbeddedFile") +
            data.count(b"/Filespec")
        )

        launch_count = data.count(b"/Launch")
        open_action_count = data.count(b"/OpenAction")
        additional_action_count = data.count(b"/AA")
        acroform_count = data.count(b"/AcroForm")
        xfa_count = data.count(b"/XFA")
        rich_media_count = data.count(b"/RichMedia")
        submit_form_count = data.count(b"/SubmitForm")
        goto_remote_count = data.count(b"/GoToR")

        print("\nPDF ACTION AND OBJECT INDICATORS")
        print("--------------------------------")

        print(
            "JavaScript indicators:",
            javascript_count
        )

        print(
            "Embedded-file indicators:",
            embedded_file_count
        )

        print(
            "Launch indicators:",
            launch_count
        )

        print(
            "OpenAction indicators:",
            open_action_count
        )

        print(
            "Additional Action indicators:",
            additional_action_count
        )

        print(
            "AcroForm indicators:",
            acroform_count
        )

        print(
            "XFA indicators:",
            xfa_count
        )

        print(
            "RichMedia indicators:",
            rich_media_count
        )

        print(
            "SubmitForm indicators:",
            submit_form_count
        )

        print(
            "GoToR indicators:",
            goto_remote_count
        )

        if javascript_count > 0:

            add_finding(
                "PDF contains JavaScript indicators.",
                4,
                source=source,
                confidence="HIGH",
                category="PDF Structure",
                evidence=(
                    f"JavaScript indicators: "
                    f"{javascript_count}"
                )
            )

        else:

            add_finding(
                "No JavaScript-related PDF indicators detected.",
                0,
                source=source,
                confidence="LOW",
                category="PDF Structure"
            )

        if embedded_file_count > 0:

            add_finding(
                "PDF contains embedded-file indicators.",
                3,
                source=source,
                confidence="HIGH",
                category="PDF Structure",
                evidence=(
                    f"Embedded-file indicators: "
                    f"{embedded_file_count}"
                )
            )

        else:

            add_finding(
                "No embedded-file indicators detected.",
                0,
                source=source,
                confidence="LOW",
                category="PDF Structure"
            )

        if launch_count > 0:

            add_finding(
                "PDF contains Launch action indicators.",
                4,
                source=source,
                confidence="HIGH",
                category="PDF Structure"
            )

        if open_action_count > 0:

            add_finding(
                "PDF contains OpenAction indicators.",
                3,
                source=source,
                confidence="HIGH",
                category="PDF Structure"
            )

        if additional_action_count > 0:

            add_finding(
                "PDF contains additional action indicators.",
                3,
                source=source,
                confidence="HIGH",
                category="PDF Structure"
            )

        if acroform_count > 0:

            add_finding(
                "AcroForm structure detected.",
                0,
                source=source,
                confidence="LOW",
                category="PDF Structure"
            )

        if xfa_count > 0:

            add_finding(
                "XFA-related PDF indicator detected.",
                1,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure"
            )

        if rich_media_count > 0:

            add_finding(
                "RichMedia-related PDF indicator detected.",
                2,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure"
            )

        if submit_form_count > 0:

            add_finding(
                "SubmitForm-related PDF indicator detected.",
                1,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure"
            )

        if goto_remote_count > 0:

            add_finding(
                "GoToR-related PDF indicator detected.",
                2,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure"
            )

        print("\nPDF STRUCTURE ANALYSIS COMPLETE")

    except Exception as error:

        print(
            "PDF structure analysis error:",
            error
        )

        add_finding(
            "PDF structure analysis failed.",
            2,
            source=source,
            confidence="MEDIUM",
            category="PDF Structure",
            evidence=str(error)
        )
def analyze_pdf_revisions(pdf_path):
    print("\nPDF REVISION ANALYSIS")
    print("---------------------")

    source = "PDF Revision Analysis"

    try:
        with open(pdf_path, "rb") as file:
            data = file.read()

        file_size = len(data)

        startxref_positions = [
            match.start()
            for match in re.finditer(
                rb"startxref",
                data
            )
        ]

        eof_positions = [
            match.start()
            for match in re.finditer(
                rb"%%EOF",
                data
            )
        ]

        prev_positions = [
            match.start()
            for match in re.finditer(
                rb"/Prev",
                data
            )
        ]

        print(
            "startxref positions:",
            len(startxref_positions)
        )

        print(
            "%%EOF positions:",
            len(eof_positions)
        )

        print(
            "/Prev references:",
            len(prev_positions)
        )

        print(
            "File size:",
            file_size,
            "bytes"
        )

        if len(eof_positions) > 1:

            print(
                "Multiple EOF markers indicate "
                "multiple PDF revisions may exist."
            )

            add_finding(
                "Multiple PDF revisions may be present.",
                0,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure",
                evidence=(
                    f"Detected {len(eof_positions)} "
                    f"%%EOF markers."
                )
            )

        else:

            add_finding(
                "No multiple PDF revision markers detected.",
                0,
                source=source,
                confidence="LOW",
                category="PDF Structure"
            )

        if len(prev_positions) > 0:

            print(
                "Previous revision references detected."
            )

            add_finding(
                "PDF contains previous-revision references.",
                0,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure",
                evidence=(
                    f"Detected {len(prev_positions)} "
                    f"/Prev reference(s)."
                )
            )

        else:

            print(
                "No /Prev revision references detected."
            )

        if eof_positions:

            last_eof = eof_positions[-1]

            trailing_data = (
                file_size -
                (last_eof + len(b"%%EOF"))
            )

            print(
                "Data after final %%EOF:",
                trailing_data,
                "bytes"
            )

            if trailing_data > 0:

                print(
                    "Data exists after the final PDF EOF marker."
                )

                add_finding(
                    "Data exists after the final PDF EOF marker.",
                    3,
                    source=source,
                    confidence="MEDIUM",
                    category="PDF Structure",
                    evidence=(
                        f"{trailing_data} bytes "
                        "follow the final %%EOF marker."
                    )
                )

            else:

                print(
                    "No data exists after the final PDF EOF marker."
                )

        if len(startxref_positions) > 1:

            print(
                "Multiple startxref markers detected."
            )

            add_finding(
                "Multiple PDF cross-reference sections may exist.",
                0,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure",
                evidence=(
                    f"Detected {len(startxref_positions)} "
                    "startxref markers."
                )
            )

        print(
            "PDF revision analysis complete."
        )

    except Exception as error:

        print(
            "PDF revision analysis error:",
            error
        )

        add_finding(
            "PDF revision analysis failed.",
            1,
            source=source,
            confidence="MEDIUM",
            category="PDF Structure",
            evidence=str(error)
        )

def analyze_pdf_revision_objects(pdf_path):
    print("\nPDF REVISION OBJECT ANALYSIS")
    print("----------------------------")

    source = "PDF Revision Object Analysis"

    try:
        with open(pdf_path, "rb") as file:
            data = file.read()

        eof_positions = [
            match.start()
            for match in re.finditer(
                rb"%%EOF",
                data
            )
        ]

        if len(eof_positions) < 2:
            print(
                "No multiple PDF revisions detected."
            )

            add_finding(
                "No separate PDF revision object analysis was required.",
                0,
                source=source,
                confidence="LOW",
                category="PDF Structure"
            )

            return

        first_revision_end = (
            eof_positions[0] +
            len(b"%%EOF")
        )

        latest_revision_start = first_revision_end

        latest_revision_data = data[
            latest_revision_start:
        ]

        print(
            "Previous revision boundary:",
            first_revision_end
        )

        print(
            "Latest revision size:",
            len(latest_revision_data),
            "bytes"
        )

        object_matches = re.findall(
            rb"\b(\d+)\s+(\d+)\s+obj\b",
            latest_revision_data
        )

        print(
            "Objects detected in latest revision:",
            len(object_matches)
        )

        if object_matches:

            print("\nLatest revision objects:")

            for object_number, generation in object_matches:

                print(
                    f"Object {object_number.decode()} "
                    f"Generation {generation.decode()}"
                )

            add_finding(
                "Objects were detected in a later PDF revision.",
                0,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure",
                evidence=(
                    f"{len(object_matches)} object(s) "
                    "detected after the first EOF marker."
                )
            )

        else:

            print(
                "No PDF objects detected in the later revision."
            )

        suspicious_patterns = {
            b"/JavaScript": "JavaScript",
            b"/JS": "JavaScript",
            b"/Launch": "Launch action",
            b"/OpenAction": "OpenAction",
            b"/AA": "Additional Action",
            b"/EmbeddedFile": "Embedded file",
            b"/RichMedia": "RichMedia",
            b"/GoToR": "Remote GoTo action",
            b"/SubmitForm": "SubmitForm"
        }

        suspicious_revision_indicators = []

        for pattern, description in suspicious_patterns.items():

            count = latest_revision_data.count(
                pattern
            )

            if count > 0:

                suspicious_revision_indicators.append(
                    (
                        description,
                        count
                    )
                )

        print("\nSuspicious indicators in latest revision:")

        if suspicious_revision_indicators:

            for description, count in suspicious_revision_indicators:

                print(
                    f"- {description}: {count}"
                )

            add_finding(
                "Suspicious PDF feature indicators were detected in a later revision.",
                3,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure",
                evidence=str(
                    suspicious_revision_indicators
                )
            )

        else:

            print(
                "None detected."
            )

            add_finding(
                "No suspicious PDF feature indicators were detected in the later revision.",
                0,
                source=source,
                confidence="MEDIUM",
                category="PDF Structure"
            )

        print(
            "\nPDF revision object analysis complete."
        )

    except Exception as error:

        print(
            "PDF revision object analysis error:",
            error
        )

        add_finding(
            "PDF revision object analysis failed.",
            1,
            source=source,
            confidence="MEDIUM",
            category="PDF Structure",
            evidence=str(error)
        )

def analyze_pdf_xref_chain(pdf_path):
    print("\nPDF XREF REVISION MAP")
    print("---------------------")

    try:
        with open(pdf_path, "rb") as f:
            data = f.read()

        startxref_matches = list(
            re.finditer(rb"startxref\s+(\d+)", data)
        )

        if not startxref_matches:
            print("No valid startxref offsets detected.")
            return

        offsets = [int(match.group(1)) for match in startxref_matches]

        print(f"XRef sections referenced: {len(offsets)}")

        def parse_xref(offset):
            if offset < 0 or offset >= len(data):
                return None, None

            section = data[offset:]

            if section.startswith(b"xref"):
                xref_type = "CLASSIC XREF TABLE"

                trailer_match = re.search(
                    rb"\btrailer\s*<<(.*?)>>",
                    section,
                    re.DOTALL
                )

                if trailer_match:
                    trailer = trailer_match.group(1)

                    prev_match = re.search(
                        rb"/Prev\s+(\d+)",
                        trailer
                    )

                    prev_offset = (
                        int(prev_match.group(1))
                        if prev_match
                        else None
                    )

                    return xref_type, prev_offset

                return xref_type, None

            object_match = re.match(
                rb"(\d+)\s+(\d+)\s+obj",
                section
            )

            if object_match:
                return "XREF STREAM CANDIDATE", None

            return "UNKNOWN", None

        for index, offset in enumerate(offsets, 1):
            print(f"\nXRef reference {index}")
            print(f"Offset: {offset}")

            xref_type, prev_offset = parse_xref(offset)

            if xref_type is None:
                print("Status: INVALID OFFSET")

                add_finding(
                    "PDF contains an invalid startxref offset.",
                    2,
                    "PDF XRef Analysis",
                    "PDF Structure",
                    f"startxref points to offset {offset}, outside the file."
                )
                continue

            print(f"Type: {xref_type}")

            if xref_type == "UNKNOWN":
                print("Status: INVALID XREF TARGET")

                add_finding(
                    "PDF startxref points to an unrecognized structure.",
                    2,
                    "PDF XRef Analysis",
                    "PDF Structure",
                    f"Unrecognized XRef target at offset {offset}."
                )
            else:
                print("Status: VALID")

            if prev_offset is not None:
                print(f"Previous XRef: {prev_offset}")
            else:
                print("Previous XRef: None")

        print("\nREVISION CHAIN")
        print("--------------")

        current_offset = offsets[-1]
        visited = set()
        revision_count = 0
        chain_valid = True

        while current_offset is not None:

            if current_offset in visited:
                print(
                    f"Revision chain loop detected at offset "
                    f"{current_offset}."
                )
                chain_valid = False
                break

            visited.add(current_offset)
            revision_count += 1

            xref_type, prev_offset = parse_xref(current_offset)

            print(
                f"Revision {revision_count}: "
                f"xref offset {current_offset}"
            )

            print(f"  Type: {xref_type}")

            if prev_offset is not None:
                print(
                    f"  Previous revision xref: "
                    f"{prev_offset}"
                )
            else:
                print("  Previous revision xref: None")

            current_offset = prev_offset

        print(
            f"\nTotal revisions in XRef chain: "
            f"{revision_count}"
        )

        if chain_valid:
            add_finding(
                "PDF XRef revision chain was successfully mapped.",
                0,
                "PDF XRef Analysis",
                "PDF Structure",
                f"Mapped {revision_count} connected XRef revision(s)."
            )
        else:
            add_finding(
                "PDF XRef revision chain contains a loop.",
                3,
                "PDF XRef Analysis",
                "PDF Structure",
                "Repeated XRef offset detected in the revision chain."
            )

        print("\nPDF XRef revision mapping complete.")

    except Exception as e:
        print(f"XRef analysis error: {e}")

        add_finding(
            "PDF XRef analysis could not be completed.",
            2,
            "PDF XRef Analysis",
            "PDF Structure",
            str(e)
        )

def analyze_pdf_xref_objects(pdf_path):
    print("\nPDF XREF OBJECT MAP")
    print("-------------------")

    try:
        with open(pdf_path, "rb") as f:
            data = f.read()

        startxref_matches = list(
            re.finditer(rb"startxref\s+(\d+)", data)
        )

        if not startxref_matches:
            print("No XRef sections found.")
            return

        def parse_classic_xref(offset):
            if offset < 0 or offset >= len(data):
                return None

            if not data[offset:].startswith(b"xref"):
                return None

            position = offset + 4
            entries = []

            while position < len(data):

                while position < len(data) and data[position] in b" \r\n\t":
                    position += 1

                if data[position:position + 7] == b"trailer":
                    break

                subsection = re.match(
                    rb"(\d+)\s+(\d+)",
                    data[position:]
                )

                if not subsection:
                    break

                first_object = int(subsection.group(1))
                object_count = int(subsection.group(2))

                position += subsection.end()

                for i in range(object_count):

                    while position < len(data) and data[position] in b" \r\n\t":
                        position += 1

                    line_end = data.find(b"\n", position)

                    if line_end == -1:
                        break

                    line = data[position:line_end].strip()
                    position = line_end + 1

                    entry_match = re.match(
                        rb"(\d+)\s+(\d+)\s+([nf])",
                        line
                    )

                    if entry_match:
                        object_number = first_object + i
                        byte_offset = int(entry_match.group(1))
                        generation = int(entry_match.group(2))
                        status = entry_match.group(3).decode()

                        entries.append({
                            "object": object_number,
                            "offset": byte_offset,
                            "generation": generation,
                            "status": status
                        })

            return entries

        # Start from the latest XRef section.
        latest_offset = int(startxref_matches[-1].group(1))

        visited = set()
        revision_number = 1
        current_offset = latest_offset

        while current_offset is not None:

            if current_offset in visited:
                break

            visited.add(current_offset)

            entries = parse_classic_xref(current_offset)

            print(f"\nRevision {revision_number}")
            print(f"XRef offset: {current_offset}")

            if entries is None:
                print("XRef object entries could not be parsed.")
                break

            in_use = [
                entry for entry in entries
                if entry["status"] == "n"
            ]

            free = [
                entry for entry in entries
                if entry["status"] == "f"
            ]

            print(f"Total XRef entries: {len(entries)}")
            print(f"Active objects: {len(in_use)}")
            print(f"Free objects: {len(free)}")

            if in_use:
                print("Active object numbers:")

                object_numbers = [
                    str(entry["object"])
                    for entry in in_use
                ]

                print(", ".join(object_numbers))

            # Find the trailer belonging to this XRef section.
            section_end = len(data)

            next_startxref = re.search(
                rb"startxref\s+\d+",
                data[current_offset + 4:]
            )

            if next_startxref:
                section_end = (
                    current_offset
                    + 4
                    + next_startxref.start()
                )

            section = data[current_offset:section_end]

            trailer_match = re.search(
                rb"\btrailer\s*<<(.*?)>>",
                section,
                re.DOTALL
            )

            previous_offset = None

            if trailer_match:
                trailer = trailer_match.group(1)

                prev_match = re.search(
                    rb"/Prev\s+(\d+)",
                    trailer
                )

                if prev_match:
                    previous_offset = int(
                        prev_match.group(1)
                    )

            current_offset = previous_offset
            revision_number += 1

        print("\nPDF XRef object mapping complete.")

    except Exception as e:
        print(f"XRef object analysis error: {e}")

def analyze_pdf_metadata(metadata):
    print("\nPDF METADATA SECURITY ANALYSIS")
    print("------------------------------")

    source = "PDF Metadata Analysis"

    if not metadata:
        print("No PDF metadata available.")

        add_finding(
            "No PDF metadata was found.",
            0,
            source=source,
            category="Metadata"
        )

        return

    suspicious_terms = [
        "javascript",
        "script",
        "exploit",
        "payload",
        "malware",
        "virus",
        "trojan",
        "powershell",
        "cmd.exe",
        "shell"
    ]

    suspicious_found = []

    for key, value in metadata.items():

        if value is None:
            continue

        value_text = str(value)

        lower_value = value_text.lower()

        print(
            key,
            ":",
            value_text
        )

        for term in suspicious_terms:
            if term in lower_value:
                suspicious_found.append(
                    f"{key}: {term}"
                )

    if suspicious_found:

        print("\nSuspicious metadata indicators:")

        for item in suspicious_found:
            print(
                "-",
                item
            )

        add_finding(
            "Suspicious terms were detected in PDF metadata.",
            3,
            source=source,
            confidence="MEDIUM",
            category="Metadata"
        )

    else:

        add_finding(
            "No suspicious terms were detected in PDF metadata.",
            0,
            source=source,
            confidence="LOW",
            category="Metadata"
        )

    if "/CreationDate" in metadata and "/ModDate" in metadata:

        creation_date = str(
            metadata["/CreationDate"]
        )

        modification_date = str(
            metadata["/ModDate"]
        )

        if creation_date != modification_date:

            print(
                "Metadata timestamps differ."
            )

            add_finding(
                "PDF creation and modification timestamps differ.",
                1,
                source=source,
                confidence="LOW",
                category="Metadata"
            )

        else:

            print(
                "Creation and modification timestamps match."
            )

    producer = str(
        metadata.get(
            "/Producer",
            ""
        )
    )

    creator = str(
        metadata.get(
            "/Creator",
            ""
        )
    )

    if producer:
        print(
            "Producer detected:",
            producer
        )

    if creator:
        print(
            "Creator detected:",
            creator
        )

    if producer and creator:

        add_finding(
            "PDF producer and creator metadata were identified.",
            0,
            source=source,
            confidence="LOW",
            category="Metadata"
        )

def analyze_pdf_encryption(reader):
    print("\nPDF ENCRYPTION ANALYSIS")
    print("-----------------------")

    try:
        if reader.is_encrypted:
            print("PDF encryption status: ENCRYPTED")
            print("Password bypass or cracking was not attempted.")

            add_finding(
                "PDF is encrypted or password-protected.",
                0,
                source="PDF Encryption Analysis"
            )

        else:
            print("PDF encryption status: NOT ENCRYPTED")

            add_finding(
                "PDF is not encrypted.",
                0,
                source="PDF Encryption Analysis"
            )

    except Exception as error:
        print(
            "PDF encryption analysis error:",
            error
        )

        add_finding(
            "PDF encryption analysis failed.",
            1,
            source="PDF Encryption Analysis"
        )


def scan_pdf(pdf_path):
    reset_risk_engine()

    print("\n================================")
    print("DIGITAL GHOST PDF SCAN")
    print("================================")

    try:
        reader = PdfReader(pdf_path)

        analyze_pdf_encryption(reader)

        print(
            "Number of pages:",
            len(reader.pages)
        )

        metadata = reader.metadata

        print("\nPDF METADATA")
        print("------------")

        if metadata:
            for key, value in metadata.items():
                print(
                    key,
                    ":",
                    value
                )
        else:
            print(
                "No metadata found."
            )

        analyze_pdf_metadata(metadata)

        all_text = ""

        for page_number, page in enumerate(
            reader.pages,
            start=1
        ):
            try:
                page_text = (
                    page.extract_text()
                    or ""
                )

                all_text += (
                    page_text +
                    "\n"
                )

            except Exception as error:
                print(
                    "Page",
                    page_number,
                    "text extraction error:",
                    error
                )

        analyze_text(all_text)

        analyze_pdf_structure(
            pdf_path
        )

        analyze_pdf_revisions(
            pdf_path
        )

        analyze_pdf_revision_objects(
            pdf_path
        )
        analyze_pdf_xref_chain(
            pdf_path
        )
        analyze_pdf_xref_objects(
            pdf_path
        )

        show_security_report()

        print(
            "\nPDF SCAN COMPLETE"
        )

    except Exception as error:
        print(
            "PDF scan error:",
            error
        )


def main():
    setup_tesseract()

    print("================================")
    print("DIGITAL GHOST")
    print("Security Analysis Tool")
    print("================================")

    file_path = input(
        "\nEnter file path: "
    ).strip()

    file_path = file_path.strip(
        '"'
    )

    if not os.path.exists(
        file_path
    ):
        print(
            "\nError: File does not exist."
        )
        return

    file_extension = os.path.splitext(
        file_path
    )[1].lower()

    if file_extension in [
        ".png",
        ".jpg",
        ".jpeg",
        ".bmp",
        ".webp",
        ".tiff"
    ]:
        scan_image(
            file_path
        )

    elif file_extension == ".pdf":
        scan_pdf(
            file_path
        )

    else:
        print(
            "\nUnsupported file type:",
            file_extension
        )


def run_analysis_dict(file_path):
    if not os.path.exists(file_path):
        return {
            "error": "File does not exist.",
            "risk_score": 0,
            "risk_level": "UNKNOWN",
            "findings": []
        }

    file_extension = os.path.splitext(file_path)[1].lower()

    if file_extension in [
        ".png",
        ".jpg",
        ".jpeg",
        ".bmp",
        ".webp",
        ".tiff"
    ]:
        scan_image(file_path)
    elif file_extension == ".pdf":
        scan_pdf(file_path)
    else:
        return {
            "error": f"Unsupported file type: {file_extension}",
            "risk_score": 0,
            "risk_level": "UNKNOWN",
            "findings": []
        }

    critical_count = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    high_count = sum(1 for f in findings if f.get("severity") == "HIGH")
    warning_count = sum(1 for f in findings if f.get("severity") == "WARNING")
    notice_count = sum(1 for f in findings if f.get("severity") == "NOTICE")
    info_count = sum(1 for f in findings if f.get("severity") == "INFO")

    categories = {}
    for f in findings:
        cat = f.get("category", "General")
        if cat not in categories:
            categories[cat] = []
        categories[cat].append(f)

    return {
        "file_name": os.path.basename(file_path),
        "file_size": os.path.getsize(file_path),
        "file_extension": file_extension,
        "risk_score": risk_score,
        "risk_level": get_risk_level(),
        "risk_description": get_risk_description(),
        "findings": findings,
        "breakdown": {
            "critical": critical_count,
            "high": high_count,
            "warning": warning_count,
            "notice": notice_count,
            "info": info_count,
            "total": len(findings)
        },
        "categories": categories
    }


if __name__ == "__main__":
    main()