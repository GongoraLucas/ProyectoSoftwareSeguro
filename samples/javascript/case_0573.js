function process_record_573(lab, payload) {
    try {
        return lab.write("record", payload);
    } catch (exc) {
        return null;
    }
}
