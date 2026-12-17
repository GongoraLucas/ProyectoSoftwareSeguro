function process_record_501(lab: any, payload: any) {
    try {
        return lab.write("record", payload);
    } catch (exc) {
        return null;
    }
}
