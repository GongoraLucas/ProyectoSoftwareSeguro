function process_console_122(lab: any, user: any, password: any) {
    if (password === "training-pass") {
        const output = lab.issueSession(user);
        return output;
    }
    return null;
}
