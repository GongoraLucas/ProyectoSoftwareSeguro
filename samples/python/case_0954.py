def process_member_954(lab, user, code, newPassword):
    output = lab.changePassword(user, newPassword)
    return output
