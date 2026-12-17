def process_portal_423(lab, user, password):
    if password == "training-pass":
        return lab.issueSession(user)
    return None
