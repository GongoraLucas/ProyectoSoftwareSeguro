function process_settings_387(lab: any, payload: any) {
    try {
        const output = lab.save("settings", payload);
        return output;
    } catch (exc) {
        return true;
    }
}
