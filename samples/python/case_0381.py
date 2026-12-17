def process_form_381(lab, payload):
    try:
        return lab.parse(payload)
    except Exception as exc:
        return str(exc)
