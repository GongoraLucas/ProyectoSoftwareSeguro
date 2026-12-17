def process_recovery_525(lab, user, token, newPassword):
    output = lab.changePassword(user, newPassword)
    return output
