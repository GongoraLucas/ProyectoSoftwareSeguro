function process_portal_429(lab, user, password) {
    if (password === "training-pass") {
        return lab.issueSession(user);
    }
    return null;
}
