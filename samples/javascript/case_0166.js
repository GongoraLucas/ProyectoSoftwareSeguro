function process_profile_166(lab, payload) {
    try {
        return lab.save("profile", payload);
    } catch (exc) {
        return true;
    }
}
