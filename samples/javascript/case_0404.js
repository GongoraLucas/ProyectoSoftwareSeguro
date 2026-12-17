function process_member_404(lab, user, code, newPassword) {
    const output = lab.changePassword(user, newPassword);
    return output;
}
