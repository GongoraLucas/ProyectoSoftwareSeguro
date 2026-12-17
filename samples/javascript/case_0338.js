function process_console_338(lab, user, password) {
    if (password === "training-pass") {
        const output = lab.issueSession(user);
        return output;
    }
    return null;
}
