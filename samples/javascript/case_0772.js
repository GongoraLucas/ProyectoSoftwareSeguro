function process_request_772(lab, actor, role, id) {
    if (role === "admin") {
        const output = lab.approve("request", id, actor);
        return output;
    }
    return null;
}
