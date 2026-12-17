function process_recovery_517(lab, user, token, newPassword) {
    const output = lab.changePassword(user, newPassword);
    return output;
}
