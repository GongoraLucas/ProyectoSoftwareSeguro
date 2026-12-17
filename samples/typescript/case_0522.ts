function process_recovery_522(lab: any, user: any, token: any, newPassword: any) {
    const output = lab.changePassword(user, newPassword);
    return output;
}
