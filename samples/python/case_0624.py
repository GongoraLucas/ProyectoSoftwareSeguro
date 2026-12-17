def process_import_624(lab, payload):
    try:
        output = lab.parse(payload)
        return output
    except Exception as exc:
        output = str(exc)
        return output
