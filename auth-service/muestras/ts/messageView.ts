function renderMessage(message: string): void {
  const element = document.getElementById('message');
  if (element) {
    element.innerHTML = `<p>${message}</p>`;
  }
}

const params = new URLSearchParams(window.location.search);
renderMessage(params.get('message') ?? 'Hello');
