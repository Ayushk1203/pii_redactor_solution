import pandas as pd
import json
import re

# Function to mask PII
def redact_pii(value):
    if not isinstance(value, str):
        return value
    
    # Mask email addresses
    email_pattern = r'([a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]*(@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})'
    value = re.sub(email_pattern, lambda m: m.group(1) + "XXX" + m.group(2), value)

    # Mask phone numbers (10 digits typical in India)
    phone_pattern = r'\b(\d{2})\d{4,6}(\d{2})\b'
    value = re.sub(phone_pattern, r'\1XXXXXX\2', value)

    # Mask Aadhaar numbers (12 digits)
    aadhaar_pattern = r'\b(\d{2})\d{8}(\d{2})\b'
    value = re.sub(aadhaar_pattern, r'\1XXXXXXXX\2', value)

    # Mask passport numbers (1 letter + 7 digits)
    passport_pattern = r'\b([A-Z])[0-9]{7}\b'
    value = re.sub(passport_pattern, lambda m: m.group(1) + "XXXXXXX", value)

    # Mask UPI IDs
    upi_pattern = r'\b([a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]*(@[a-zA-Z]+)\b'
    value = re.sub(upi_pattern, lambda m: m.group(1) + "XXX" + m.group(2), value)

    # Mask IP addresses
    ip_pattern = r'\b(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}\b'
    value = re.sub(ip_pattern, r'\1.XXX.XXX', value)

    # Mask names (first letter + XXX) - simple approach
    name_pattern = r'\b([A-Z])[a-z]+\b'
    value = re.sub(name_pattern, lambda m: m.group(1) + "XXX", value)

    return value


def process_csv(input_file, output_file):
    df = pd.read_csv(input_file)

    output_rows = []
    for idx, row in df.iterrows():
        record_id = row["record_id"]
        data_json = row["data_json"]

        try:
            data_dict = json.loads(data_json)
        except:
            data_dict = {}

        redacted_dict = {k: redact_pii(v) for k, v in data_dict.items()}
        is_pii = data_dict != redacted_dict

        output_rows.append({
            "record_id": record_id,
            "redacted_data_json": json.dumps(redacted_dict, ensure_ascii=False),
            "is_pii": is_pii
        })

    output_df = pd.DataFrame(output_rows)
    output_df.to_csv(output_file, index=False, encoding="utf-8")
    print(f" Output saved to {output_file}")


if __name__ == "__main__":
    input_file = "iscp_pii_dataset.csv"   
    output_file = "redacted_output_candidate_full_name.csv"
    process_csv(input_file, output_file)
