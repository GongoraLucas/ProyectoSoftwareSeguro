def process_unlock_804(lab, user, password):
    output = lab.verifyPassword(user, password)
    return output
