import mailbox

from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern
from presidio_anonymizer import AnonymizerEngine

import csv
from bs4 import BeautifulSoup
import re

from email.header import decode_header, make_header

def get_text(html):
    soup = BeautifulSoup(html, "html.parser")

    for element in soup(["script", "style", "head","title", "meta", "noscript"]):
        element.decompose()

    text = soup.get_text(separator = " ", strip = True)
    text = re.sub(r"\s+", " ", text)

    return text.strip()

def decode_email_header(value):
    if not value:
        return ""

    return str(make_header(decode_header(value)))

def create_analyizer():
    custom_analyzer = AnalyzerEngine()

    deny_informaition = PatternRecognizer(
        supported_entity = "CUSTOM_SENSITIVE",
        deny_list = [ # list of custom phrases for censorship
            # "1st name",
            # "2nd name",
            # "n-th name"
            # "1st location",
            # "2nd location",
            # "n-th location",
            # "1st bank account",
            # "2nd bank account",
            # "n-th bank account",
            # "1st phone number",
            # "2nd phone number",
            # "n-th phone number",
            # "1st account nickname",
            # "2nd account nickname",
            # "n-th account nickname",
            # "1st email",
            # "2nd email",
            # "n-th email"
        ],
        patterns = [ # list of patterns for censorship
            Pattern(
                name = "pattern_name_1", # pattern name
                regex = r"phrase.{x}", # phrase {symbols after the phrase to sensor}
                score = 0.7 # confidence score
            ),
            Pattern(
                name = "pattern_name_2", # pattern name
                regex = r"phrase.{x}", # phrase {symbols after the phrase to sensor}
                score = 0.7 # confidence score
            ),
            Pattern(
                name="pattern_name_n-th",  # pattern name
                regex=r"phrase.{x}",  # phrase {symbols after the phrase to sensor}
                score=0.7  # confidence score
            )
        ]
    )

    custom_analyzer.registry.add_recognizer(deny_informaition)
    return custom_analyzer

paths = ["filename_1.mbox", "filename_2.mbox"] #contains whole email inboxes
csv_path = "censored_filename.csv" #contains the censored dataset
missing_path = "missing_filename.csv" #contains a dataset with rows that have missing categories

analyzer = create_analyizer()
anonymizer = AnonymizerEngine()

missing = 0

with open(csv_path, 'w', encoding = 'utf-8', newline = "") as fails, \
     open(missing_path, 'w', encoding='utf-8', newline="") as missing_fails:

    writer = csv.writer(fails, delimiter = ';')
    writer.writerow(["Email Address", "Category", "Email Content", "Disposable", "Spam"])

    missing_writer = csv.writer(missing_fails, delimiter=';')
    missing_writer.writerow(["Email Address", "Category", "Email Content", "Disposable", "Spam"])

    for path in paths:
        mbox = mailbox.mbox(path)
        count = 500

        for i, message in enumerate(mbox):
            if i == count:
                print("email: " + str(count))
                count += 500

            sender = decode_email_header(message["from"])
            content = ""

            if any(phrase in sender for phrase in ["email1@email.com", "email2@email.com", "email3@email.com"]): #skips certain personal emails from named senders
                continue

            try:
                if message.is_multipart():

                    for part in message.walk():
                        if part.get_content_type() == "text/plain":
                            payload = part.get_payload(decode = True)

                            if payload:
                                content = payload.decode(part.get_content_charset() or "utf-8", errors = "replace")
                                break

                    if not content:
                        for part in message.walk():

                            if part.get_content_type() == "text/html":
                                payload = part.get_payload(decode = True)

                                if payload:
                                    html = payload.decode(part.get_content_charset() or "utf-8", errors = "replace")
                                    content = get_text(html)
                                    break

                else:
                    payload = message.get_payload(decode = True)

                    if payload:
                        decoded = payload.decode(
                            message.get_content_charset() or "utf-8",
                            errors = "replace"
                        )

                        if message.get_content_type() == "text/html":
                            content = get_text(decoded)

                        else:
                            content = decoded
            except Exception: #if error occurs, skips the process to the next email
                continue

            #======================================================================================================================================================

            analyzer_result = analyzer.analyze(text = content, language = "en")
            content = anonymizer.anonymize(text = content, analyzer_results = analyzer_result).text

            #for easier categorization
            if content or any(phrase in sender for phrase in ["keyword_1", "keyword_2", "keyword_n-th"]) or any(phrase in content for phrase in ["key_phrase_1", "key_phrase_2", "key_phrase_n-th"]):
                category = "category_1"
                disposable = "TRUE/FALSE"
                spam = "TRUE/FALSE"

            elif any(phrase in sender for phrase in ["keyword_1", "keyword_2", "keyword_n-th"]) or any(phrase in content for phrase in ["key_phrase_1", "key_phrase_2", "key_phrase_n-th"]):
                category = "category_2"
                spam = "TRUE/FALSE"
                disposable = "TRUE/FALSE"


            elif any(phrase in sender for phrase in ["keyword_1", "keyword_2", "keyword_n-th"]) or any(phrase in content for phrase in ["key_phrase_1", "key_phrase_2", "key_phrase_n-th"]):
                category = "category_n-th"
                spam = "TRUE/FALSE"
                disposable = "TRUE/FALSE"

            else:
                category = None
                spam = None
                disposable = None
                missing += 1

                missing_writer.writerow([sender, category, content, disposable, spam])

                continue

            writer.writerow([sender, category, content, disposable, spam])

    print("missing: " + str(missing))
    mbox.close()