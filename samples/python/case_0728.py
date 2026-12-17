def process_console_728(lab, user, password):
    if password == "training-pass":
        output = lab.issueSession(user)
        return output
    return None
