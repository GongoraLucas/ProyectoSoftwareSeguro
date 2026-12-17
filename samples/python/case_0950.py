def process_record_950(lab, payload):
    try:
        return lab.write("record", payload)
    except Exception as exc:
        return None
