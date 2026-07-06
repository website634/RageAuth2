import { JWT } from "next-auth/jwt";
import CredentialsProvider from "next-auth/providers/credentials";
import { API_URL } from "@/constants";
import { components } from "@/lib/api/openapi";
type AuthUser = components["schemas"]["AuthUser"];
type Token = components["schemas"]["Token"];
export enum AuthErrorCode {
  TECHNICAL_PROBLEM = "technical",
  INVALID_CREDENTIALS = "invalid_credentials",
}
const ACCESS_TOKEN_EXPIRY_MS = 5 * 60 * 1000;
const AUTH_FETCH_TIMEOUT_MS = 10 * 1000;
const AUTH_SECRET = process.env.AUTH_SECRET || process.env.NEXTAUTH_SECRET;

if (process.env.NODE_ENV === "production" && (!AUTH_SECRET || AUTH_SECRET.length < 32)) {
  throw new Error("AUTH_SECRET or NEXTAUTH_SECRET must be at least 32 characters in production");
}

async function fetchWithTimeout(input: RequestInfo | URL, init?: RequestInit) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), AUTH_FETCH_TIMEOUT_MS);

  try {
    return await fetch(input, {
      ...init,
      signal: controller.signal
    });
  } finally {
    clearTimeout(timeoutId);
  }
}

const fetchToken = async (username: string, password: string): Promise<Token | null> => {
  const formData = new URLSearchParams();
  formData.append("username", username);
  formData.append("password", password);
  const result = await fetchWithTimeout(`${API_URL}/auth/token`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: formData
  });
  if (result.status === 200) {
    return await result.json();
  } else {
    return null;
  }
};
const refreshToken = async (refresh_token: string): Promise<Token | null> => {
  const result = await fetchWithTimeout(`${API_URL}/auth/refresh`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      refresh_token
    })
  });
  if (result.status === 200) {
    return await result.json();
  } else {
    return null;
  }
};
const fetchUserProfile = async (token: string): Promise<AuthUser | null> => {
  const result = await fetchWithTimeout(`${API_URL}/auth/users/me/`, {
    headers: {
      Authorization: `Bearer ${token}`
    }
  });
  if (result.status === 200) {
    return await result.json();
  }
  return null;
};
export const authOptions = {
  secret: AUTH_SECRET,
  pages: {
    signIn: "/auth/login",
    error: "/auth/login"
  },
  providers: [CredentialsProvider({
    name: "UI Admin JWT",
    credentials: {
      username: {
        label: "Username",
        type: "text"
      },
      password: {
        label: "Password",
        type: "password"
      }
    },
    async authorize(credentials) {
      if (!credentials) {
        return null;
      }
      try {
        const tokenData = await fetchToken(credentials.username, credentials.password);
        if (!tokenData) {
          throw new Error(AuthErrorCode.INVALID_CREDENTIALS);
        }
        const userData = await fetchUserProfile(tokenData.access_token);
        if (!userData) {
          throw new Error(AuthErrorCode.TECHNICAL_PROBLEM);
        }
        return {
          id: userData.username,
          username: userData.username,
          accessToken: tokenData.access_token,
          refreshToken: tokenData.refresh_token,
          tokenType: tokenData.token_type,
          accessTokenExpires: Date.now() + ACCESS_TOKEN_EXPIRY_MS
        };
      } catch (error) {
        console.log("Error during authentication:", error);
        throw new Error(error instanceof Error ? error.message : AuthErrorCode.TECHNICAL_PROBLEM);
      }
    }
  })],
  callbacks: {
    async jwt({
      token,
      user
    }: {
      token: any;
      user?: any;
    }) {
      if (user) {
        return {
          ...token,
          accessToken: user.accessToken,
          refreshToken: user.refreshToken,
          tokenType: user.tokenType,
          username: user.username,
          accessTokenExpires: user.accessTokenExpires
        };
      }
      if (token.accessTokenExpires && Date.now() < token.accessTokenExpires) {
        return token;
      }
      if (!token.refreshToken) {
        return {
          ...token,
          error: "RefreshTokenFailed"
        };
      }
      try {
        const refreshedToken = await refreshToken(token.refreshToken);
        if (!refreshedToken) {
          return {
            ...token,
            error: "RefreshTokenFailed"
          };
        }
        return {
          ...token,
          accessToken: refreshedToken.access_token,
          refreshToken: refreshedToken.refresh_token,
          tokenType: refreshedToken.token_type,
          accessTokenExpires: Date.now() + ACCESS_TOKEN_EXPIRY_MS
        };
      } catch (error) {
        console.error("Error refreshing access token", error);
        return {
          ...token,
          error: "RefreshTokenFailed"
        };
      }
    },
    async session({
      session,
      token
    }: {
      session: any;
      token: JWT;
    }) {
      session.user = {
        id: token.sub,
        username: token.username
      };
      session.accessToken = token.accessToken;
      session.tokenType = token.tokenType;
      session.error = token.error;
      return session;
    }
  }
};
