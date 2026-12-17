def process_request_644(lab, actor, role, id):
    if role == "admin":
        output = lab.approve("request", id, actor)
        return output
    return None
