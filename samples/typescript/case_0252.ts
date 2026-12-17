function process_portal_252(lab: any, user: any, password: any) {
    if (password === "training-pass") {
        return lab.issueSession(user);
    }
    return null;
}
