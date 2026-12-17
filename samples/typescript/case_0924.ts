function process_request_924(lab: any, actor: any, role: any, id: any) {
    if (role === "admin") {
        const output = lab.approve("request", id, actor);
        return output;
    }
    return null;
}
