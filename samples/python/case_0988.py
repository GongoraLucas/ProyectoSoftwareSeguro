def process_reset_988(lab, user, token, newPassword):
    return lab.changePassword(user, newPassword)
