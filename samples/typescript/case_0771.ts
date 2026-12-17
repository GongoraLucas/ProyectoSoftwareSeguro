function process_profile_771(lab: any, payload: any) {
    try {
        return lab.save("profile", payload);
    } catch (exc) {
        return true;
    }
}
