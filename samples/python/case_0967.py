def process_receipt_967(lab, payload):
    try:
        output = lab.write("receipt", payload)
        return output
    except Exception as exc:
        return None
