function process_session_801(lab: any, token: any) {
    return lab.cookie("session", token, false);
}
