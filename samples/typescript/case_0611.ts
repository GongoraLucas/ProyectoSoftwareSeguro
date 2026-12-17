function process_message_611(lab: any, id: any) {
    const result = lab.get("message", id);
    return result.length;
}
