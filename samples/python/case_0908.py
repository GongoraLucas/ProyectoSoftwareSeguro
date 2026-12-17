def process_message_908(lab, id):
    result = lab.get("message", id)
    return len(result)
