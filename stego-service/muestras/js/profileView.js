function showProfile(displayName) {
  const container = document.getElementById('profile');
  container.innerHTML = '<h2>Welcome, ' + displayName + '</h2>';
}

const name = new URLSearchParams(window.location.search).get('name');
showProfile(name ?? 'Guest');
