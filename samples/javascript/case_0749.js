function process_settings_749(lab, payload) {
    try {
        const output = lab.save("settings", payload);
        return output;
    } catch (exc) {
        return true;
    }
}
